//! Sui signer key parsing and block signing, shared across crates.

use std::path::Path;

use crate::{BlockSigner, Error, Header, Signature};
use sui_crypto::ed25519::Ed25519PrivateKey;
use sui_crypto::Signer;
use sui_sdk_types::{Address, Ed25519PublicKey, SimpleSignature};

/// Parses a Sui ed25519 signer key from a string, accepting both formats the
/// Sui CLI produces:
/// - Bech32 `suiprivkey1...` (the canonical encoding `from_suiprivkey` expects).
/// - Raw base64: the contents of a `.key` file written by `sui keytool`, a
///   33-byte payload = 1-byte scheme flag (`0x00` for ed25519) + 32-byte scalar.
///
/// The string is lowercased before bech32 decoding so mixed-case inputs don't
/// fail.
///
/// # Errors
///
/// Returns a message when the input is neither valid bech32 nor valid
/// base64, when the base64 payload is not 33 bytes, or when the scheme flag
/// is not `0x00` (ed25519).
pub fn parse_signer_key(s: &str) -> Result<Ed25519PrivateKey, String> {
    let trimmed = s.trim();
    if trimmed.starts_with("suiprivkey") {
        return Ed25519PrivateKey::from_suiprivkey(&trimmed.to_lowercase())
            .map_err(|e| e.to_string());
    }
    let raw = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, trimmed)
        .map_err(|e| format!("not bech32 and not valid base64: {e}"))?;
    if raw.len() != 33 {
        return Err(format!(
            "base64 payload is {} bytes, expected 33 (flag + ed25519 key)",
            raw.len()
        ));
    }
    if raw[0] != 0x00 {
        return Err(format!(
            "unsupported key scheme flag: {} (expected 0 for ed25519)",
            raw[0]
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw[1..]);
    Ok(Ed25519PrivateKey::new(key))
}

/// Signs block headers with an ed25519 key loaded from a suiprivkey file.
///
/// This is the canonical `BlockSigner` implementation; it lives next to the
/// trait so the interface and its reference impl stay coupled.
pub struct Ed25519BlockSigner {
    key: Ed25519PrivateKey,
}

impl Ed25519BlockSigner {
    /// Loads the signer key from a suiprivkey file.
    ///
    /// Accepts both formats the Sui CLI produces: Bech32 `suiprivkey1...` and
    /// raw base64 (33-byte flag + key payload), via `parse_signer_key`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Execution`] when the file cannot be read or the key
    /// string does not parse.
    pub fn from_suiprivkey_file(path: &Path) -> Result<Self, Error> {
        let key_str = std::fs::read_to_string(path)
            .map_err(|e| Error::Execution(format!("reading block key: {e}")))?
            .trim()
            .to_string();
        let key = parse_signer_key(&key_str)
            .map_err(|e| Error::Execution(format!("invalid block key: {e}")))?;
        Ok(Self { key })
    }

    /// Builds a signer from an already-parsed key — the rotation watcher's
    /// hot-swap path, which holds keys in memory, not files.
    #[must_use]
    pub fn from_key(key: Ed25519PrivateKey) -> Self {
        Self { key }
    }

    /// Returns the sequencer's ed25519 public key.
    #[must_use]
    pub fn pub_key(&self) -> Ed25519PublicKey {
        self.key.public_key()
    }

    /// Borrows the signing key — the hot-swap path clones it into the
    /// runner's swappable signer.
    #[must_use]
    pub fn key(&self) -> &Ed25519PrivateKey {
        &self.key
    }

    /// Returns the Sui address derived from the public key.
    #[must_use]
    pub fn address(&self) -> Address {
        self.key.public_key().derive_address()
    }
}

impl BlockSigner for Ed25519BlockSigner {
    fn sign_header(&self, header: &Header) -> Result<Signature, Error> {
        let msg = header.signing_message();
        let sig: SimpleSignature = self
            .key
            .try_sign(&msg)
            .map_err(|e| Error::Execution(format!("signing header: {e}")))?;
        let SimpleSignature::Ed25519 { signature, .. } = sig else {
            return Err(Error::Execution("unexpected signature scheme".into()));
        };
        Ok(signature.into())
    }

    fn signer_pubkey(&self) -> [u8; 32] {
        self.key.public_key().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BECH32_KEY: &str =
        "suiprivkey1qquyqrneucq64ggzftlm4lsnkqd7jxjjf0wwzjn65jnue0c4n7kh6nj0zzk";
    const BASE64_KEY: &str = "ADhADnnmAaqhAkr/uv4TsBvpGlJL3OFKeqSnzL8Vn619";

    #[test]
    fn accepts_bech32_and_base64() {
        let from_bech32 = parse_signer_key(BECH32_KEY).expect("bech32 key should parse");
        let from_b64 = parse_signer_key(BASE64_KEY).expect("base64 key should parse");
        assert_eq!(
            from_bech32.public_key(),
            from_b64.public_key(),
            "both formats must derive the same public key",
        );
    }

    #[test]
    fn trims_whitespace() {
        let padded = format!("  {BASE64_KEY}  ");
        let key = parse_signer_key(&padded).expect("whitespace should be trimmed");
        let baseline = parse_signer_key(BASE64_KEY).expect("baseline key should parse");
        assert_eq!(key.public_key(), baseline.public_key());
    }

    #[test]
    fn rejects_wrong_payload_length() {
        let too_short =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [0u8; 32]);
        assert!(parse_signer_key(&too_short).is_err());
    }

    #[test]
    fn rejects_unsupported_scheme_flag() {
        let mut raw = vec![0x01];
        raw.extend_from_slice(&[0u8; 32]);
        let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, raw);
        assert!(parse_signer_key(&encoded).is_err());
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_signer_key("not-a-key").is_err());
        assert!(parse_signer_key("").is_err());
    }

    #[test]
    fn signer_pubkey_roundtrips_and_carries_on_the_header() {
        use crate::{BlockSigner, Header};
        use sui_crypto::Verifier;
        use sui_sdk_types::Ed25519PublicKey;

        let key = parse_signer_key(BECH32_KEY).expect("bech32 key should parse");
        let signer = Ed25519BlockSigner::from_key(key.clone());
        let carried = signer.signer_pubkey();
        assert_eq!(
            carried,
            <Ed25519PublicKey as Into<[u8; 32]>>::into(key.public_key())
        );

        let header = Header {
            height: 1,
            parent_hash: [0; 32],
            state_root: [0; 32],
            timestamp: 1,
            signer_pubkey: Some(carried),
        };
        let sig = signer.sign_header(&header).expect("header should sign");
        let vk = sui_crypto::ed25519::Ed25519VerifyingKey::new(&key.public_key())
            .expect("verifying key builds");
        let sui_sig = sui_sdk_types::Ed25519Signature::new(sig);
        vk.verify(&header.signing_message(), &sui_sig)
            .expect("signature verifies under the carried key");

        let mut keyless = header.clone();
        keyless.signer_pubkey = None;
        vk.verify(&keyless.signing_message(), &sui_sig)
            .expect_err("a keyed signature never verifies on a keyless message");
    }
}
