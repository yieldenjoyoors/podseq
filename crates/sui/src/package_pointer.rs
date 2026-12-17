//! Active-package pointer: the chain-published answer to "which package id
//! do callers resolve?".
//!
//! Move calls do not route from the original package id to later versions,
//! so after an upgrade every caller must resolve the new id. The upgrade
//! ceremony records it in a dynamic field of the Registry
//! (`settlement::activate_package`, keyed by `settlement::PackageKey`);
//! this module mirrors the Move side for readers — the sequencer's settle
//! path and the relayer's release path follow the pointer instead of
//! requiring a config edit per node per upgrade.
//!
//! Absent pointer = the package has never been upgraded = the configured
//! origin id is active. That is `Ok(None)`, never an error.

use crate::inbox::{InboxError, InboxTransport};
use sui_sdk_types::Address;

/// The raw dynamic-field key holding the active-package pointer — the
/// stdlib `vector<u8>` type with the value below. A stdlib type is STABLE
/// across package upgrades: a typed key like `settlement::PackageKey`
/// re-addresses with the defining package, so the pointer the upgraded
/// module writes lands under a different field than the one origin-package
/// readers derive (found live 2026-12-17 — the typed pointer was invisible
/// to every follower after the first upgrade).
fn pointer_key_type_tag() -> sui_sdk_types::TypeTag {
    sui_sdk_types::TypeTag::Vector(Box::new(sui_sdk_types::TypeTag::U8))
}

fn pointer_key_bcs() -> Vec<u8> {
    // BCS of the `vector<u8>` key value — uleb128 length prefix + bytes. The
    // node's dynamic-field derivation hashes the BCS-encoded key (the VM
    // hands it the name's BCS), not the raw bytes.
    bcs::to_bytes(&b"active_package_pointer".to_vec()).expect("bcs of a vector<u8> cannot fail")
}

/// Returns the dynamic-field object id holding the active-package pointer on
/// the Registry; mirrors `settlement::set_active_pointer` (raw
/// `vector<u8>` key, BCS value b"active_package_pointer").
#[must_use]
pub fn package_pointer_field_id(registry: Address) -> Address {
    registry.derive_dynamic_child_id(&pointer_key_type_tag(), &pointer_key_bcs())
}

/// Decodes the active package id from raw `Field<vector<u8>, address>` BCS.
///
/// # Errors
///
/// Truncated or malformed field BCS.
pub fn parse_pointer_field(field_bcs: &[u8]) -> Result<Address, InboxError> {
    #[derive(serde::Deserialize)]
    struct FieldBcs {
        #[allow(dead_code)]
        id: Address,
        #[allow(dead_code)]
        name: Vec<u8>,
        value: Address,
    }
    let field: FieldBcs = bcs::from_bytes(field_bcs)
        .map_err(|e| InboxError::Parse(format!("package-pointer field BCS: {e}")))?;
    Ok(field.value)
}

/// Reads the active-package pointer from Sui.
pub struct PackagePointerReader<T> {
    transport: T,
    registry: Address,
}

impl<T: InboxTransport> PackagePointerReader<T> {
    /// Creates a reader for the Registry at `registry`. The pointer field is
    /// package-independent (raw stdlib key) — no origin id needed.
    pub fn new(transport: T, registry: Address) -> Self {
        Self {
            transport,
            registry,
        }
    }

    /// The active package id, `Ok(None)` while the package has never been
    /// upgraded (the configured origin id is active). Transport errors
    /// propagate: a follower must never read a partition as "no pointer".
    ///
    /// # Errors
    ///
    /// Rpc failures from the transport, or BCS decode errors on a present
    /// field.
    pub async fn active_package(&self) -> Result<Option<Address>, InboxError> {
        match self
            .transport
            .object_contents(&package_pointer_field_id(self.registry))
            .await
        {
            Ok(bytes) => Ok(Some(parse_pointer_field(&bytes)?)),
            Err(InboxError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// The pure decision behind following the pointer: the id callers should
/// resolve now, `None` when nothing changes (no pointer, same id, or the
/// follower is disabled).
#[must_use]
pub fn pointer_action(
    configured: Address,
    pointer: Option<Address>,
    follow_enabled: bool,
) -> Option<Address> {
    if !follow_enabled {
        return None;
    }
    match pointer {
        Some(id) if id != configured => Some(id),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const REGISTRY: Address = Address::new([0x55; 32]);
    const PACKAGE: Address = Address::new([0x66; 32]);
    const ACTIVE: Address = Address::new([0x77; 32]);

    #[derive(Default)]
    struct MockTransport {
        objects: BTreeMap<Address, Vec<u8>>,
        fail: bool,
    }

    impl InboxTransport for MockTransport {
        fn object_contents<'a>(
            &'a self,
            id: &'a Address,
        ) -> crate::inbox::InboxFuture<'a, Result<Vec<u8>, InboxError>> {
            Box::pin(async move {
                if self.fail {
                    return Err(InboxError::Rpc("transport down".into()));
                }
                self.objects
                    .get(id)
                    .cloned()
                    .ok_or_else(|| InboxError::NotFound(format!("no object {id}")))
            })
        }

        fn field_contents<'a>(
            &'a self,
            _table: &'a Address,
            _key: u64,
        ) -> crate::inbox::InboxFuture<'a, Result<Option<Vec<u8>>, InboxError>> {
            Box::pin(async move { Ok(None) })
        }
    }

    /// Builds the on-chain `Field<vector<u8>, address>` bytes with BCS on a
    /// mirror struct — never hand-rolled prefixes.
    fn pointer_field_bytes(active: Address) -> Vec<u8> {
        #[derive(serde::Serialize)]
        struct FieldBcs {
            id: Address,
            name: Vec<u8>,
            value: Address,
        }
        let mut uid = [0u8; 32];
        uid[0] = 0xAA;
        bcs::to_bytes(&FieldBcs {
            id: Address::new(uid),
            name: b"active_package_pointer".to_vec(),
            value: active,
        })
        .expect("mirror struct serializes")
    }

    #[test]
    fn field_id_is_deterministic_and_registry_bound() {
        let a = package_pointer_field_id(REGISTRY);
        let b = package_pointer_field_id(REGISTRY);
        assert_eq!(a, b);
        let other_registry = package_pointer_field_id(Address::new([0x56; 32]));
        assert_ne!(a, other_registry);
    }

    #[test]
    fn parse_pointer_field_reads_the_active_package() {
        assert_eq!(
            parse_pointer_field(&pointer_field_bytes(ACTIVE)).expect("valid field"),
            ACTIVE
        );
    }

    #[test]
    fn parse_pointer_field_rejects_malformed_bytes() {
        let bytes = pointer_field_bytes(ACTIVE);
        assert!(parse_pointer_field(&bytes[..bytes.len() - 4]).is_err());
        assert!(parse_pointer_field(&[]).is_err());
    }

    #[tokio::test]
    async fn reader_returns_the_active_package() {
        let mut transport = MockTransport::default();
        transport.objects.insert(
            package_pointer_field_id(REGISTRY),
            pointer_field_bytes(ACTIVE),
        );
        let reader = PackagePointerReader::new(transport, REGISTRY);
        assert_eq!(reader.active_package().await.expect("read"), Some(ACTIVE));
    }

    #[tokio::test]
    async fn reader_treats_a_missing_pointer_as_none() {
        let reader = PackagePointerReader::new(MockTransport::default(), REGISTRY);
        assert_eq!(reader.active_package().await.expect("read"), None);
    }

    #[tokio::test]
    async fn reader_propagates_transport_errors() {
        let reader = PackagePointerReader::new(
            MockTransport {
                fail: true,
                ..MockTransport::default()
            },
            REGISTRY,
        );
        assert!(reader.active_package().await.is_err());
    }

    #[test]
    fn pointer_action_follows_only_a_differing_id_when_enabled() {
        assert_eq!(pointer_action(PACKAGE, Some(ACTIVE), true), Some(ACTIVE));
        // Same id (operator repointed config, or a re-activated ceremony): no-op.
        assert_eq!(pointer_action(ACTIVE, Some(ACTIVE), true), None);
        // Never upgraded: no-op.
        assert_eq!(pointer_action(PACKAGE, None, true), None);
        // Disabled: never follows, even on a live pointer.
        assert_eq!(pointer_action(PACKAGE, Some(ACTIVE), false), None);
    }
}
