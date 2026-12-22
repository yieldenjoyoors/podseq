//! The runner's block signer: the configured key until a rotation adopt
//! lands, then the adopted key.
//!
//! The registry's rotation state is what authorizes block signers on chain
//! (K3: full nodes anchor the header-carried key to
//! `rotation::accepted_block_signers`), so the signing key must follow the
//! authority swap. The rotation watcher records every adopt in the shared
//! [`AdoptedKey`] cell before touching any signer; this wrapper reads that
//! cell per block, so the swap needs no extra plumbing and no lock on the
//! production loop.

use podseq_core::keys::Ed25519BlockSigner;
use podseq_core::{BlockSigner, Error, Header, Signature};
use podseq_sui::rotation::AdoptedKey;
use sui_crypto::ed25519::Ed25519PrivateKey;

pub struct HotBlockSigner {
    fallback: Ed25519PrivateKey,
    adopted: AdoptedKey,
}

impl HotBlockSigner {
    /// Wraps the configured file key with the watcher's adopt cell.
    #[must_use]
    pub fn new(fallback: Ed25519PrivateKey, adopted: AdoptedKey) -> Self {
        Self { fallback, adopted }
    }

    /// The key that must sign the next block: the adopted key once a
    /// rotation lands, the file key before that.
    fn current_key(&self) -> Ed25519PrivateKey {
        self.adopted
            .get()
            .unwrap_or_else(|| self.fallback.clone())
    }
}

impl BlockSigner for HotBlockSigner {
    fn sign_header(&self, header: &Header) -> Result<Signature, Error> {
        Ed25519BlockSigner::from_key(self.current_key()).sign_header(header)
    }

    fn signer_pubkey(&self) -> [u8; 32] {
        Ed25519BlockSigner::from_key(self.current_key()).signer_pubkey()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sui_crypto::{Signer, Verifier};
    use sui_sdk_types::Ed25519PublicKey;

    fn key_from_seed(seed: u8) -> Ed25519PrivateKey {
        Ed25519PrivateKey::new([seed; 32])
    }

    fn header_for(signer: &dyn BlockSigner) -> Header {
        Header {
            height: 1,
            parent_hash: [0; 32],
            state_root: [0; 32],
            timestamp: 1,
            signer_pubkey: Some(signer.signer_pubkey()),
        }
    }

    fn verify_under(header: &Header, sig: &[u8; 64], key: &Ed25519PrivateKey) -> bool {
        let vk = sui_crypto::ed25519::Ed25519VerifyingKey::new(&key.public_key())
            .expect("verifying key builds");
        vk.verify(
            &header.signing_message(),
            &sui_sdk_types::Ed25519Signature::new(*sig),
        )
        .is_ok()
    }

    #[test]
    fn signs_with_the_fallback_until_an_adopt_lands() {
        let fallback = key_from_seed(1);
        let hot = HotBlockSigner::new(fallback.clone(), AdoptedKey::default());
        let expected = fallback.public_key();

        let sig = hot
            .sign_header(&header_for(&hot))
            .expect("fallback key signs");
        assert!(verify_under(&header_for(&hot), &sig, &fallback));
        assert_eq!(
            <Ed25519PublicKey as Into<[u8; 32]>>::into(expected),
            hot.signer_pubkey()
        );
    }

    #[test]
    fn the_adopt_flips_the_signing_key_in_place() {
        let fallback = key_from_seed(1);
        let adopted_key = key_from_seed(2);
        let adopted = AdoptedKey::default();
        let hot = HotBlockSigner::new(fallback.clone(), adopted.clone());

        adopted.set(adopted_key.clone());
        let header = header_for(&hot);
        let sig = hot.sign_header(&header).expect("adopted key signs");
        assert!(verify_under(&header, &sig, &adopted_key));
        assert!(!verify_under(&header, &sig, &fallback));
        assert_eq!(
            <Ed25519PublicKey as Into<[u8; 32]>>::into(adopted_key.public_key()),
            hot.signer_pubkey()
        );
    }

    #[test]
    fn swaps_behind_the_trait_object() {
        let fallback = key_from_seed(3);
        let adopted = AdoptedKey::default();
        let hot: std::sync::Arc<dyn BlockSigner> =
            std::sync::Arc::new(HotBlockSigner::new(fallback.clone(), adopted.clone()));
        assert_eq!(
            <Ed25519PublicKey as Into<[u8; 32]>>::into(fallback.public_key()),
            hot.signer_pubkey()
        );

        let next = key_from_seed(4);
        adopted.set(next.clone());
        assert_eq!(
            <Ed25519PublicKey as Into<[u8; 32]>>::into(next.public_key()),
            hot.signer_pubkey()
        );
    }
}
