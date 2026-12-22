//! Core types and interfaces for the podseq sequencer.

#![forbid(unsafe_code)]

pub mod keys;
pub mod runtime;

pub use keys::{parse_signer_key, Ed25519BlockSigner};

use std::fmt;
use std::future::Future;

use serde::{Deserialize, Serialize};

/// A 32-byte hash identifying a block or header.
pub type Hash = [u8; 32];

/// A 64-byte signature produced by a block signer.
pub type Signature = [u8; 64];

/// Identifier for a blob published to the data availability layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlobId(pub Hash);

/// Sequencer-produced block header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub height: u64,
    pub parent_hash: Hash,
    pub state_root: Hash,
    pub timestamp: u64,
    /// The block signer's ed25519 public key. Carried so a full node can
    /// verify a rotated key's signature and anchor it to the registry's
    /// rotation state on Sui; `None` on blocks built before the field
    /// existed, which verifiers check against the statically configured key.
    #[serde(default)]
    pub signer_pubkey: Option<[u8; 32]>,
}

/// A sequencer block: header, opaque payload data, and optional signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: Header,
    pub data: Vec<u8>,
    #[serde(with = "serde_signature")]
    pub signature: Option<Signature>,
}

/// Treats a blob as a batch: one publish stores one or more blocks under a single blob id, and a fetch returns the whole batch.
pub trait DataAvailability: Send + Sync {
    fn publish(&self, blocks: &[Block]) -> impl Future<Output = Result<BlobId, Error>> + Send;
    fn fetch(&self, id: &BlobId) -> impl Future<Output = Result<Vec<Block>, Error>> + Send;
}

/// Commits a block and its DA blob id to the settlement layer.
pub trait Settlement: Send + Sync {
    fn commit(
        &self,
        block: &Block,
        blob: &BlobId,
    ) -> impl Future<Output = Result<(), Error>> + Send;
}

/// Signs a header to produce a block signature.
pub trait BlockSigner: Send + Sync {
    /// Signs `header`'s signing message.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Execution`] when the signing operation fails.
    fn sign_header(&self, header: &Header) -> Result<Signature, Error>;

    /// The signer's ed25519 public key. Headers carry it, so verifiers can
    /// check a signature against the key that made it and anchor that key to
    /// the chain-authorized signer set.
    fn signer_pubkey(&self) -> [u8; 32];
}

impl Header {
    /// BCS-like encoding of the header fields for signing.
    ///
    /// A carried `signer_pubkey` is part of the message, so the signature
    /// commits to the exact key it verifies under.
    #[must_use]
    pub fn signing_message(&self) -> Vec<u8> {
        let mut msg = Vec::with_capacity(8 + 32 + 32 + 8 + 32);
        msg.extend_from_slice(&self.height.to_le_bytes());
        msg.extend_from_slice(&self.parent_hash);
        msg.extend_from_slice(&self.state_root);
        msg.extend_from_slice(&self.timestamp.to_le_bytes());
        if let Some(key) = self.signer_pubkey {
            msg.extend_from_slice(&key);
        }
        msg
    }
}

/// Errors returned by core sequencer operations.
#[derive(Debug)]
pub enum Error {
    InvalidBlock(String),
    Execution(String),
    DataAvailability(String),
    Settlement(String),
    Network(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidBlock(msg) => write!(f, "invalid block: {msg}"),
            Error::Execution(msg) => write!(f, "execution failure: {msg}"),
            Error::DataAvailability(msg) => write!(f, "data availability failure: {msg}"),
            Error::Settlement(msg) => write!(f, "settlement failure: {msg}"),
            Error::Network(msg) => write!(f, "network failure: {msg}"),
        }
    }
}

impl std::error::Error for Error {}

/// Serde helpers for the `Signature` type (arrays > 32 don't auto-derive serde).
mod serde_signature {
    use super::Signature;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    // serde's `serialize_with` contract fixes the parameter as `&Option<T>`;
    // `Option<&T>` would break the call site.
    #[allow(clippy::ref_option)]
    pub fn serialize<S: Serializer>(sig: &Option<Signature>, s: S) -> Result<S::Ok, S::Error> {
        sig.map(|arr| arr.to_vec()).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Signature>, D::Error> {
        let opt: Option<Vec<u8>> = Option::deserialize(d)?;
        opt.map(|v| {
            v.try_into()
                .map_err(|_| serde::de::Error::custom("expected 64-byte signature"))
        })
        .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_id_roundtrips() {
        let id = BlobId([1u8; 32]);
        assert_eq!(id.0, [1u8; 32]);
    }

    #[test]
    fn error_displays() {
        let err = Error::DataAvailability("timeout".into());
        assert_eq!(err.to_string(), "data availability failure: timeout");
    }

    #[test]
    fn header_signing_message_is_deterministic() {
        let h = Header {
            height: 42,
            parent_hash: [1; 32],
            state_root: [2; 32],
            timestamp: 100,
            signer_pubkey: None,
        };
        let msg1 = h.signing_message();
        let msg2 = h.signing_message();
        assert_eq!(msg1, msg2);
        assert_eq!(msg1.len(), 80);
    }

    #[test]
    fn carried_signer_key_commits_to_the_message() {
        let keyless = Header {
            height: 42,
            parent_hash: [1; 32],
            state_root: [2; 32],
            timestamp: 100,
            signer_pubkey: None,
        };
        let mut keyed = keyless.clone();
        keyed.signer_pubkey = Some([7; 32]);
        let msg = keyed.signing_message();
        assert_eq!(msg.len(), 112);
        assert_eq!(&msg[80..], &[7u8; 32]);
        assert_eq!(&msg[..80], &keyless.signing_message());
        let mut other_key = keyed.clone();
        other_key.signer_pubkey = Some([9; 32]);
        assert_ne!(msg, other_key.signing_message());
    }

    #[test]
    fn header_serde_roundtrips_with_and_without_carried_key() {
        let keyed = Header {
            height: 1,
            parent_hash: [3; 32],
            state_root: [4; 32],
            timestamp: 7,
            signer_pubkey: Some([5; 32]),
        };
        let json = serde_json::to_string(&keyed).unwrap();
        assert_eq!(serde_json::from_str::<Header>(&json).unwrap(), keyed);

        // Pre-wire persisted blocks carry no key field; the default keeps
        // them deserializable.
        let keyless = Header {
            height: 1,
            parent_hash: [3; 32],
            state_root: [4; 32],
            timestamp: 7,
            signer_pubkey: None,
        };
        let legacy = serde_json::to_string(&keyless)
            .unwrap()
            .replace(r#","signer_pubkey":null"#, "");
        assert_eq!(serde_json::from_str::<Header>(&legacy).unwrap(), keyless);
    }
}
