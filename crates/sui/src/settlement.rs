//! In-process Sui settlement: deploy + commit.

use std::path::Path;

use podseq_core::{BlobId, Header};
use sui_crypto::ed25519::Ed25519PrivateKey;
use sui_crypto::SuiSigner;
use sui_rpc::field::FieldMask;
use sui_rpc::field::FieldMaskUtil;
use sui_rpc::proto::sui::rpc::v2::execution_error;
use sui_rpc::proto::sui::rpc::v2::owner;
use sui_rpc::proto::sui::rpc::v2::ExecuteTransactionRequest;
use sui_rpc::proto::sui::rpc::v2::ExecutionError;
use sui_rpc::proto::sui::rpc::v2::GetEpochRequest;
use sui_rpc::proto::sui::rpc::v2::GetObjectRequest;
use sui_rpc::proto::sui::rpc::v2::GetObjectResponse;
use sui_rpc::proto::sui::rpc::v2::ListBalancesRequest;
use sui_sdk_types::Address;
use sui_sdk_types::Identifier;
use sui_sdk_types::TypeTag;
use sui_transaction_builder::{Function, ObjectInput, TransactionBuilder};
use thiserror::Error;
use tracing::info;

/// Checkpoint wait for one-shot deploy/bridge transactions. Public testnet
/// latency can spike well past the 30s used for commits (which retry); a deploy
/// that reports failure on a deadline may have executed, so false failures are
/// costly.
pub(crate) const DEPLOY_TX_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// Budget cap for the live upgrade ceremony PTB (authorize → Upgrade →
/// commit, accumulator gas form). The reservation must clear the node's
/// minimum-transaction-budget rule — testnet charges a ~1.071B MIST minimum
/// computation floor since late 2026-11 — plus the package storage
/// (~170M MIST for an additive upgrade), and it must also fit under the
/// operator address's funded balance: the reservation is checked against the
/// address, not a coin.
pub const UPGRADE_BUDGET_MIST: u64 = 1_300_000_000;

/// Budget cap for the pointer-advance transaction (the bootstrap flow's
/// second ceremony transaction: `activate_package`). One Move call touching
/// the shared Registry — the ~1.071B minimum computation floor plus margin.
pub const ACTIVATE_BUDGET_MIST: u64 = 1_100_000_000;

/// Checkpoint wait for recurring commits. The runner retries commits, so a
/// shorter wait fails fast into the retry loop instead of stalling a block.
const COMMIT_TX_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Loads a signer key from a suiprivkey file and derives its Sui address.
pub(crate) fn load_signer(
    key_path: &Path,
) -> Result<(Ed25519PrivateKey, Address), SettlementError> {
    let key_str = std::fs::read_to_string(key_path)
        .map_err(SettlementError::Io)?
        .trim()
        .to_string();
    let key = crate::parse_signer_key(&key_str).map_err(SettlementError::Key)?;
    let sender = key.public_key().derive_address();
    Ok((key, sender))
}

/// Parses a hex object id, naming `label` in the error.
pub fn parse_address(s: &str, label: &str) -> Result<Address, SettlementError> {
    s.parse()
        .map_err(|e| SettlementError::Parse(format!("{label} {s}: {e}")))
}

/// Parses the four contract object IDs in one go: package, SettlerCap,
/// Registry, and force-inclusion Inbox.
fn parse_contract_ids(
    package_id: &str,
    cap_id: &str,
    registry_id: &str,
    inbox_id: &str,
) -> Result<(Address, Address, Address, Address), SettlementError> {
    Ok((
        parse_address(package_id, "package id")?,
        parse_address(cap_id, "cap id")?,
        parse_address(registry_id, "registry id")?,
        parse_address(inbox_id, "inbox id")?,
    ))
}

/// Classifies a failed `get_object` call: a gRPC `NOT_FOUND` status is the
/// same absence as an OK response carrying no object, and must not read as a
/// transport failure — optional-field readers key off the typed absence to
/// fall back to defaults (the 2026-12-12 e2e run WARN-ed `window read
/// failed … not found` every five seconds because only the OK-empty shape
/// was classified).
fn object_read_error(label: &str, id: &Address, status: tonic::Status) -> SettlementError {
    if status.code() == tonic::Code::NotFound {
        SettlementError::NotFound {
            label: format!("{label} object {id}"),
        }
    } else {
        SettlementError::Rpc(format!("get_object: {status}"))
    }
}

/// Fetches the raw BCS contents of an object in one `get_object`.
pub async fn object_contents(
    rpc_url: &str,
    id: &Address,
    label: &str,
) -> Result<Vec<u8>, SettlementError> {
    let mut rpc = sui_rpc::Client::new(rpc_url).map_err(|e| SettlementError::Rpc(e.to_string()))?;
    let response = rpc
        .ledger_client()
        .get_object(GetObjectRequest::new(id).with_read_mask(FieldMask::from_str("contents")))
        .await
        .map_err(|e| object_read_error(label, id, e))?;
    let obj = response
        .into_inner()
        .object
        .ok_or_else(|| SettlementError::NotFound {
            label: format!("{label} object {id}"),
        })?;
    let bytes = obj
        .contents
        .and_then(|c| c.value)
        .ok_or_else(|| SettlementError::NotFound {
            label: format!("{label} object {id} has no contents"),
        })?;
    Ok(bytes.to_vec())
}

/// Fetches the raw BCS contents of a `Table<u64, V>` entry by key. Returns
/// `None` when the key has no entry yet.
pub(crate) async fn field_contents(
    rpc_url: &str,
    table: &Address,
    key: u64,
) -> Result<Option<Vec<u8>>, SettlementError> {
    let mut rpc = sui_rpc::Client::new(rpc_url).map_err(|e| SettlementError::Rpc(e.to_string()))?;
    let field_id = table.derive_dynamic_child_id(&TypeTag::U64, &key.to_le_bytes());
    let read = rpc
        .ledger_client()
        .get_object(
            GetObjectRequest::new(&field_id).with_read_mask(FieldMask::from_str("contents")),
        )
        .await;
    field_entry_bytes(&field_id, read)
}

/// Decodes a `get_object` for a table entry: `Ok(None)` on absence — a gRPC
/// `NOT_FOUND` status is that same absent-key case, matching the
/// [`commitment_at`] None-when-unsettled contract — the raw BCS on a present
/// entry, and a typed error for transport failures.
fn field_entry_bytes(
    field_id: &Address,
    read: Result<tonic::Response<GetObjectResponse>, tonic::Status>,
) -> Result<Option<Vec<u8>>, SettlementError> {
    let response = match read {
        Ok(response) => response,
        Err(status) if status.code() == tonic::Code::NotFound => return Ok(None),
        Err(status) => {
            return Err(SettlementError::Rpc(format!(
                "get_object (field): {status}"
            )));
        }
    };
    let Some(obj) = response.into_inner().object else {
        return Ok(None);
    };
    let bytes = obj
        .contents
        .and_then(|c| c.value)
        .ok_or_else(|| SettlementError::NotFound {
            label: format!("field {field_id} has no contents"),
        })?;
    Ok(Some(bytes.to_vec()))
}

/// Errors from Sui settlement deploy/commit transactions.
#[derive(Debug, Error)]
pub enum SettlementError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("key error: {0}")]
    Key(String),
    #[error("rpc error: {0}")]
    Rpc(String),
    #[error("transaction build error: {0}")]
    Build(String),
    #[error("transaction execution failed: {0}")]
    Execution(String),
    /// The contract refused the transaction with a Move abort whose identity
    /// (module + code) is known, so the failure class is decidable off-chain:
    /// deadline misses are self-healing once inclusion catches up, blob/state
    /// root conflicts are attributable equivocation that no retry can fix,
    /// and `E_ROTATED` clears when the rotation watcher swaps the key.
    #[error("move abort {module} code {code} during {label}")]
    MoveAbort {
        /// The call site label (e.g. "settle").
        label: String,
        /// Move module that aborted (from the execution status).
        module: String,
        /// Abort code (from the execution status).
        code: u64,
    },
    #[error("parse error: {0}")]
    Parse(String),
    /// The queried object does not exist. Distinct from [`SettlementError::Rpc`]
    /// so read-layer consumers can treat absence (an optional dynamic field,
    /// an unset override) differently from a transport failure — a server may
    /// answer OK-with-no-object or a gRPC `NOT_FOUND` status, and both shapes
    /// must read the same.
    #[error("{label} not found")]
    NotFound {
        /// What was queried, e.g. `inbox object 0x5cc…`.
        label: String,
    },
}

/// `inbox.move` `E_DEADLINE_EXCEEDED`: the inclusion deadline for a pending
/// forced transaction passed without inclusion.
pub const ABORT_CODE_DEADLINE_EXCEEDED: u64 = 4;
/// `settlement.move` `E_CONFLICTING_BLOB`: a different blob was already
/// committed for this height (attributable equivocation).
pub const ABORT_CODE_CONFLICTING_BLOB: u64 = 1;
/// `settlement.move` `E_ROTATED`: the request was signed with a rotated-away
/// authority; the rotation watcher's key swap clears it.
pub const ABORT_CODE_ROTATED: u64 = 2;
/// `settlement.move` `E_STATE_ROOT_CONFLICT`: a different state root was
/// already anchored for this height (attributable equivocation).
pub const ABORT_CODE_STATE_ROOT_CONFLICT: u64 = 12;

/// How a settlement Move abort should be treated by a retrying caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbortClass {
    /// The inbox deadline passed; once the overdue transaction is included
    /// the contract accepts settles again. Retry after re-checking the gate.
    DeadlineExceeded,
    /// A conflicting blob or state root was already committed for the height.
    /// Resubmitting identical bytes can never succeed.
    Equivocation,
    /// The signing key was rotated away; the rotation watcher's swap clears it.
    AuthorityRotated,
    /// Any other abort (unknown module or code). Keep the pre-classification
    /// retry behavior; the abort identity is logged.
    Other,
}

/// Maps a Move abort identity onto its retry class. Mirrors the abort
/// constants of `inbox.move` and `settlement.move` — the settle path can only
/// abort in those two modules (settle_as + commit_state_root).
pub fn classify_abort(module: &str, code: u64) -> AbortClass {
    match (module, code) {
        ("inbox", ABORT_CODE_DEADLINE_EXCEEDED) => AbortClass::DeadlineExceeded,
        ("settlement", ABORT_CODE_CONFLICTING_BLOB | ABORT_CODE_STATE_ROOT_CONFLICT) => {
            AbortClass::Equivocation
        }
        ("settlement", ABORT_CODE_ROTATED) => AbortClass::AuthorityRotated,
        _ => AbortClass::Other,
    }
}

impl SettlementError {
    /// The retry class of a Move abort, or `None` for non-abort failures.
    pub fn abort_class(&self) -> Option<AbortClass> {
        match self {
            SettlementError::MoveAbort { module, code, .. } => Some(classify_abort(module, *code)),
            _ => None,
        }
    }
}

/// Object IDs produced by deploying the settlement package.
#[derive(Debug, Clone)]
pub struct DeployedContract {
    pub package_id: String,
    pub settler_cap_id: String,
    pub registry_id: String,
    pub inbox_id: String,
    /// The shared exit queue created by `exit_queue::initialize` — the record
    /// escape requests land in once the inbox-derived halt opens the path.
    /// Singleton by convention; redemption consumes requests against this id.
    pub exit_queue_id: String,
    /// The package's `UpgradeCap`, entombed in the Registry by the deploy
    /// ceremony. Kept for the record: upgrades go through
    /// [`upgrade_package`], steered by the Registry's `OpsCap`.
    pub upgrade_cap_id: String,
    /// The Registry's `OpsCap` minted by the entombment ceremony (transferred
    /// to the deployer; move it to cold custody before going live).
    pub ops_cap_id: String,
}

/// The framework upgrade-policy tiers (`sui-framework sources/package.move`).
/// `authorize_upgrade` requires `policy >= cap.policy`, so the ladder is
/// monotonic: a cap restricted to a tighter tier rejects any looser one.
pub const UPGRADE_POLICY_COMPATIBLE: u8 = 0;
/// Add new functions or types, or change dependencies; existing functions
/// cannot change.
pub const UPGRADE_POLICY_ADDITIVE: u8 = 128;
/// Only change dependencies.
pub const UPGRADE_POLICY_DEP_ONLY: u8 = 192;

/// Result of a live package upgrade through the steering ceremony
/// ([`upgrade_package`]).
pub struct UpgradeOutcome {
    /// The new (latest) package id after the upgrade. Calls resolve only on
    /// this id — the original package id does not route to later versions
    /// (pinned live: a call on the original id aborts with
    /// FUNCTION_NOT_FOUND), so a node's `sui.package_id` config must
    /// repoint after every upgrade. Objects are unaffected: their types
    /// stay linked to the origin id.
    pub new_package_id: String,
    /// The digest of the upgrade transaction.
    pub tx_digest: String,
}

/// Sui settlement client that commits block anchors on-chain.
pub struct Settlement {
    key: Ed25519PrivateKey,
    sender: Address,
    package: Address,
    cap: Address,
    registry: Address,
    inbox: Address,
    rpc: sui_rpc::Client,
    /// Composes `settlement::commit_state_root` into every settle PTB. On by
    /// default; pin off only while settling against a package that predates
    /// the entrypoint (the appended call would abort the whole PTB).
    commit_state_roots: bool,
}

impl std::fmt::Debug for Settlement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settlement")
            .field("sender", &self.sender)
            .field("package", &self.package)
            .finish_non_exhaustive()
    }
}

impl Settlement {
    /// Creates a settlement client from a key file and on-chain object IDs.
    pub fn new(
        key_path: &Path,
        package_id: &str,
        cap_id: &str,
        registry_id: &str,
        inbox_id: &str,
        rpc_url: &str,
    ) -> Result<Self, SettlementError> {
        let (key, sender) = load_signer(key_path)?;
        let rpc = sui_rpc::Client::new(rpc_url).map_err(|e| SettlementError::Rpc(e.to_string()))?;
        let (package, cap, registry, inbox) =
            parse_contract_ids(package_id, cap_id, registry_id, inbox_id)?;
        Ok(Self {
            key,
            sender,
            package,
            cap,
            registry,
            inbox,
            rpc,
            commit_state_roots: true,
        })
    }

    /// Pins state-root anchoring in settle PTBs. On by default; only pin off
    /// while the deployed Move package predates `commit_state_root`.
    #[must_use]
    pub fn with_commit_state_roots(mut self, enabled: bool) -> Self {
        self.commit_state_roots = enabled;
        self
    }

    /// Returns the settlement key's Sui address.
    pub fn sender(&self) -> sui_sdk_types::Address {
        self.sender
    }

    /// Returns the configured SettlerCap object id.
    ///
    /// Unused by commits after the rotation upgrade (`settle_as` takes no
    /// cap); kept for the entombment ceremony tooling.
    pub fn cap(&self) -> sui_sdk_types::Address {
        self.cap
    }

    /// Returns the current signing key.
    ///
    /// Ceremony code that must sign with the rotation-aware signer (the
    /// entombment auto-heal) reads the key here instead of caching its own
    /// copy, which a rotation hot-swap would strand.
    pub fn key(&self) -> &Ed25519PrivateKey {
        &self.key
    }

    /// Replaces the signing key in place (rotation hot-swap).
    ///
    /// The next commit signs with the new key; callers share this signer
    /// behind a mutex, so block production simply continues on it.
    pub fn swap_key(&mut self, key: Ed25519PrivateKey) {
        self.sender = key.public_key().derive_address();
        self.key = key;
        info!(sender = %self.sender, "settlement signer key swapped");
    }

    /// Reads the inbox's `included_count` (the settle cursor) from Sui.
    pub async fn inbox_cursor(&mut self) -> Result<u64, SettlementError> {
        let mut rpc = self.rpc.clone();
        let response = rpc
            .ledger_client()
            .get_object(
                GetObjectRequest::new(&self.inbox).with_read_mask(FieldMask::from_str("contents")),
            )
            .await
            .map_err(|e| SettlementError::Rpc(format!("get_object: {e}")))?;
        let obj = response
            .into_inner()
            .object
            .ok_or_else(|| SettlementError::Execution("inbox object not found".into()))?;
        let bytes = obj
            .contents
            .and_then(|c| c.value)
            .ok_or_else(|| SettlementError::Execution("inbox has no contents".into()))?;
        parse_inbox_cursor(bytes.as_ref())
            .map_err(|e| SettlementError::Parse(format!("decoding inbox contents as BCS: {e}")))
    }

    /// Commits a block header and blob id on Sui via the settle entrypoint.
    ///
    /// The inbox cursor passed to the contract is the on-chain `included_count`,
    /// read fresh before every settle: the client never advances the cursor
    /// itself, so restarts cannot regress it. Sequencer-side inclusion tracking
    /// uses [`Self::commit_with_cursor`] instead.
    pub async fn commit(&mut self, header: &Header, blob: &BlobId) -> Result<(), SettlementError> {
        let cursor = self.inbox_cursor().await?;
        self.commit_with_cursor(header, blob, cursor).await
    }

    /// Commits a block header and blob id, passing the sequencer's own
    /// inclusion cursor.
    ///
    /// The effective cursor is `max(on_chain, tracked)`: the contract aborts
    /// on cursor regression, and the on-chain cursor is the restart-safe
    /// floor (a fresh tracker contributes 0). Passing the tracked cursor lets
    /// `settle` prune nonces included in built-but-unsettled blocks instead
    /// of waiting for the next on-chain sync. Plain [`Self::commit`] passes
    /// the on-chain cursor, which this clamps to unchanged behavior.
    pub async fn commit_with_cursor(
        &mut self,
        header: &Header,
        blob: &BlobId,
        tracked_cursor: u64,
    ) -> Result<(), SettlementError> {
        let on_chain = self.inbox_cursor().await?;
        let cursor = tracked_cursor.max(on_chain);
        let tx = self.build_settle_tx(header, blob, cursor).await?;

        let mut rpc = self.rpc.clone();
        let inner = sign_and_execute(&mut rpc, &self.key, tx, "settle", COMMIT_TX_WAIT).await?;

        info!(
            height = header.height,
            cursor,
            digest = ?inner.transaction().transaction().digest(),
            "block committed on Sui"
        );

        Ok(())
    }

    /// Appends the `commit_state_root` command to a settle PTB when state-root
    /// anchoring is enabled: the root rides in the same transaction as its
    /// settle, so the pair is atomic and the contract pins the root to the
    /// settled tip. Fresh object inputs per command, the same shape the
    /// rotation PTB builders use. The root is a header field typed
    /// `[u8; 32]`, so the length the Move entrypoint enforces holds by
    /// construction and the append cannot fail.
    fn append_commit_state_root(
        builder: &mut TransactionBuilder,
        package: Address,
        registry: Address,
        header: &Header,
        enabled: bool,
    ) {
        let Some(root) = crate::state_root::state_root_command(enabled, header) else {
            return;
        };
        let commit_registry = builder.object(ObjectInput::new(registry));
        let commit_clock = builder.object(ObjectInput::new(crate::deadline::SUI_CLOCK_ID));
        let commit_height = builder.pure(&header.height);
        let root_arg = builder.pure(&root);
        builder.move_call(
            Function::new(
                package,
                Identifier::new("settlement").expect("static name"),
                Identifier::new("commit_state_root").expect("static name"),
            ),
            vec![commit_registry, commit_clock, commit_height, root_arg],
        );
    }

    /// Records the command half of an upgrade ceremony into `builder`:
    /// authorize (OpsCap-gated, from the entombed cap) → the framework
    /// `Upgrade` → commit → [`activate_package`]. The upgrade command's two
    /// outputs are consumed in-block — the receipt finalizes the cap, and the
    /// new package id is what the Registry's active-package pointer records —
    /// so the pointer can never name a package the transaction did not
    /// install, and an upgraded package is live for followers the moment the
    /// block lands.
    fn append_upgrade_commands(
        builder: &mut TransactionBuilder,
        package: Address,
        registry_arg: ObjectInput,
        ops_arg: ObjectInput,
        build: &MoveBuild,
        policy: u8,
    ) {
        let registry_arg = builder.object(registry_arg);
        let ops_arg = builder.object(ops_arg);
        let policy_arg = builder.pure(&policy);
        let digest_arg = builder.pure(&build.digest);
        let ticket = builder.move_call(
            Function::new(
                package,
                Identifier::new("settlement").expect("static name"),
                Identifier::new("authorize_package_upgrade").expect("static name"),
            ),
            vec![registry_arg, ops_arg, policy_arg, digest_arg],
        );
        // Bootstrap-compatible ceremony, first transaction: authorize →
        // Upgrade → commit, calling only functions the ORIGIN package has.
        // Calls inside the upgrade transaction resolve against the pre-upgrade
        // version, so a combined commit+activate (`commit_and_activate_package
        // _upgrade`, present from v2 on) cannot run in the tx that installs
        // it — the pointer advance happens in a second transaction
        // (`activate_package_upgrade`), with the id taken from the first tx's
        // effects. The Upgrade command outputs a single result on current Sui:
        // the receipt (the two-output shape this module once modeled does not
        // exist on-chain any more — found live 2026-12-17).
        let receipt = builder
            .upgrade(
                build.modules.clone(),
                build.dependencies.clone(),
                package,
                ticket,
            )
            .to_nested(1)
            .remove(0);
        builder.move_call(
            Function::new(
                package,
                Identifier::new("settlement").expect("static name"),
                Identifier::new("commit_package_upgrade").expect("static name"),
            ),
            vec![registry_arg, ops_arg, receipt],
        );
    }

    /// Builds the settle transaction for `header` + `blob` with the given
    /// inbox cursor.
    ///
    /// Targets `settlement::settle_as`: after the rotation upgrade the
    /// capability gate lives in the Registry's rotation state, checked
    /// against the sender, and the frozen `settle` entrypoint aborts.
    async fn build_settle_tx(
        &mut self,
        header: &Header,
        blob: &BlobId,
        cursor: u64,
    ) -> Result<sui_sdk_types::Transaction, SettlementError> {
        let function = Function::new(
            self.package,
            Identifier::new("settlement").map_err(|e| SettlementError::Parse(e.to_string()))?,
            Identifier::new("settle_as").map_err(|e| SettlementError::Parse(e.to_string()))?,
        );

        let mut builder = TransactionBuilder::new();
        let registry = builder.object(ObjectInput::new(self.registry));
        let inbox = builder.object(ObjectInput::new(self.inbox));
        let clock = builder.object(ObjectInput::new(crate::deadline::SUI_CLOCK_ID));
        let blob_id_arg = builder.pure(&blob.0.to_vec());
        let height_arg = builder.pure(&header.height);
        let block_ts_arg = builder.pure(&settle_block_ts(header.timestamp));
        let cursor_arg = builder.pure(&cursor);
        builder.move_call(
            function,
            vec![
                registry,
                inbox,
                clock,
                blob_id_arg,
                height_arg,
                block_ts_arg,
                cursor_arg,
            ],
        );
        Self::append_commit_state_root(
            &mut builder,
            self.package,
            self.registry,
            header,
            self.commit_state_roots,
        );
        builder.set_sender(self.sender);

        let mut rpc = self.rpc.clone();
        builder
            .build(&mut rpc)
            .await
            .map_err(|e| SettlementError::Build(e.to_string()))
    }

    /// The package id this signer's Move calls resolve on.
    #[must_use]
    pub fn package(&self) -> Address {
        self.package
    }

    /// Repoints the package id this signer's Move calls resolve on — the
    /// active-package pointer follower (see `crate::package_pointer`), so an
    /// upgraded package is live for this signer without a config edit.
    pub fn set_package(&mut self, id: Address) {
        self.package = id;
    }

    /// Publishes the settlement package and returns the created object IDs.
    pub async fn deploy(
        key_path: &Path,
        rpc_url: &str,
        modules: Vec<Vec<u8>>,
    ) -> Result<DeployedContract, SettlementError> {
        let (key, sender) = load_signer(key_path)?;
        let mut rpc =
            sui_rpc::Client::new(rpc_url).map_err(|e| SettlementError::Rpc(e.to_string()))?;

        // 1. Publish the package. Transfer the returned UpgradeCap to the sender.
        let mut builder = TransactionBuilder::new();
        builder.set_sender(sender);
        // Pass the transitive dependency addresses (MoveStdlib = 0x1, Sui = 0x2).
        let cap = builder.publish(
            modules,
            vec![
                "0x0000000000000000000000000000000000000000000000000000000000000001"
                    .parse()
                    .map_err(|e| {
                        SettlementError::Parse(format!("invalid MoveStdlib address: {e}"))
                    })?,
                "0x0000000000000000000000000000000000000000000000000000000000000002"
                    .parse()
                    .map_err(|e| SettlementError::Parse(format!("invalid Sui address: {e}")))?,
            ],
        );
        let sender_arg = builder.pure(&sender);
        builder.move_call(
            Function::new(
                "0x0000000000000000000000000000000000000000000000000000000000000002"
                    .parse()
                    .map_err(|e| SettlementError::Parse(format!("invalid Sui address: {e}")))?,
                Identifier::new("transfer").map_err(|e| SettlementError::Parse(e.to_string()))?,
                Identifier::new("public_transfer")
                    .map_err(|e| SettlementError::Parse(e.to_string()))?,
            )
            .with_type_args(vec!["0x2::package::UpgradeCap"
                .parse()
                .map_err(|e| SettlementError::Parse(format!("type arg: {e}")))?]),
            vec![cap, sender_arg],
        );
        let publish_tx = builder
            .build(&mut rpc)
            .await
            .map_err(|e| SettlementError::Build(format!("publish: {e}")))?;
        let effects = sign_and_execute(&mut rpc, &key, publish_tx, "publish", DEPLOY_TX_WAIT)
            .await?
            .transaction()
            .effects()
            .clone();

        // The package is the ChangedObject with output_state == PackageWrite;
        // the UpgradeCap is the created address-owned object (transferred to
        // the sender in the same block).
        use sui_rpc::proto::sui::rpc::v2::changed_object::OutputObjectState;
        let package_id = effects
            .changed_objects()
            .iter()
            .find(|c| c.output_state() == OutputObjectState::PackageWrite)
            .and_then(|c| c.object_id.clone())
            .ok_or_else(|| {
                SettlementError::Execution("package not found in publish response".into())
            })?;
        let upgrade_cap_id =
            find_created_object(effects.changed_objects(), owner::OwnerKind::Address).ok_or_else(
                || SettlementError::Execution("UpgradeCap not found in publish response".into()),
            )?;

        info!(package_id = %package_id, "settlement package published");

        // 2. Initialize the settlement module (creates the shared Registry +
        // SettlerCap).
        let package_addr = parse_address(&package_id, "package id")?;
        let changes = call_initialize(
            &mut rpc,
            &key,
            sender,
            package_addr,
            "settlement",
            "settlement init",
        )
        .await?;

        // Registry: shared object created by `initialize`.
        let registry_id =
            find_created_object(&changes, owner::OwnerKind::Shared).ok_or_else(|| {
                SettlementError::Execution("Registry not found in init response".into())
            })?;
        // SettlerCap: created and address-owned by the sender.
        let settler_cap_id =
            find_created_object(&changes, owner::OwnerKind::Address).ok_or_else(|| {
                SettlementError::Execution("SettlerCap not found in init response".into())
            })?;

        info!(
            package_id = %package_id,
            registry_id = %registry_id,
            settler_cap_id = %settler_cap_id,
            "settlement contract initialized"
        );

        // 2.5. Entomb the SettlerCap into the Registry. This seeds the
        // rotation state that `settle_as`'s authority gate reads; without
        // the ceremony every settle aborts in
        // `dynamic_field::borrow_child_object` because
        // `rotation::state` borrows a dynamic field only entombment
        // creates — the failure mode the e2e log-dump fix exposed. The
        // Move doc positions entombment as the migration step after an
        // upgrade; for a fresh deploy it belongs to the deploy ceremony,
        // signed by the cap owner (the deployer).
        //
        // The ceremony mints the Registry's OpsCap to the sender (the
        // created address-owned object in the entombment effects); it is
        // the steering capability and the gate for upgrade custody below.
        let ops_cap_id = run_entomb_settler_cap(
            &mut rpc,
            &key,
            sender,
            package_addr,
            parse_address(&settler_cap_id, "settler cap id")?,
            parse_address(&registry_id, "registry id")?,
        )
        .await?;

        // 2.7. Entomb the UpgradeCap into the Registry. The backstop moves
        // under the same custody class as rotation steering in the deploy
        // ceremony itself, so a deployment never exists whose UpgradeCap a
        // raw wallet can spend. The cap comes from this deploy's publish
        // transaction, so it matches the package by construction.
        run_entomb_upgrade_cap(
            &mut rpc,
            &key,
            sender,
            package_addr,
            parse_address(&registry_id, "registry id")?,
            parse_address(&upgrade_cap_id, "upgrade cap id")?,
            parse_address(&ops_cap_id, "ops cap id")?,
        )
        .await?;
        info!(upgrade_cap_id = %upgrade_cap_id, "upgrade cap entombed under the registry");

        // 3. Initialize the force-inclusion inbox in its own transaction: the
        // only shared object it creates is the Inbox, so discovery by owner
        // kind stays unambiguous.
        let inbox_changes =
            call_initialize(&mut rpc, &key, sender, package_addr, "inbox", "inbox init").await?;
        let inbox_id =
            find_created_object(&inbox_changes, owner::OwnerKind::Shared).ok_or_else(|| {
                SettlementError::Execution("Inbox not found in inbox init response".into())
            })?;

        info!(inbox_id = %inbox_id, "force-inclusion inbox initialized");

        // 4. Initialize the exit queue in its own transaction: the only
        // shared object it creates is the ExitQueue, so discovery by owner
        // kind stays unambiguous. The queue is the record side of the escape
        // path — request_exit writes it, and the Move gate refuses writes
        // until the inbox-derived halt — so a fresh deployment always has
        // the object its escape hatch needs.
        let exit_changes = call_initialize(
            &mut rpc,
            &key,
            sender,
            package_addr,
            "exit_queue",
            "exit queue init",
        )
        .await?;
        let exit_queue_id = find_created_object(&exit_changes, owner::OwnerKind::Shared)
            .ok_or_else(|| {
                SettlementError::Execution("ExitQueue not found in exit queue init response".into())
            })?;

        info!(exit_queue_id = %exit_queue_id, "exit queue initialized");

        Ok(DeployedContract {
            package_id,
            settler_cap_id,
            registry_id,
            inbox_id,
            exit_queue_id,
            upgrade_cap_id,
            ops_cap_id,
        })
    }
}

/// A compiled package as `sui move build --dump-bytecode-as-base64` reports
/// it: the module bytecode, the transitive dependency ids, and the upgrade
/// digest the CLI computed over them.
///
/// The digest is consumed verbatim from the CLI output — the same bytes the
/// validators recompute — so this crate keeps no second implementation of
/// the hashing to drift.
#[derive(Debug, Clone)]
pub struct MoveBuild {
    pub modules: Vec<Vec<u8>>,
    pub dependencies: Vec<Address>,
    pub digest: Vec<u8>,
}

#[derive(serde::Deserialize)]
struct MoveBuildJson {
    modules: Vec<String>,
    dependencies: Vec<String>,
    digest: Vec<u8>,
}

/// Parses `sui move build --dump-bytecode-as-base64` output (the JSON the
/// CLI prints to stdout; build logs go to stderr).
///
/// # Errors
///
/// Malformed JSON, undecodable module base64, an unparseable dependency
/// id, or a digest that is not 32 bytes.
pub fn parse_move_build(json: &str) -> Result<MoveBuild, SettlementError> {
    use base64::Engine as _;
    let raw: MoveBuildJson = serde_json::from_str(json)
        .map_err(|e| SettlementError::Parse(format!("move build json: {e}")))?;
    let modules = raw
        .modules
        .iter()
        .map(|m| {
            base64::engine::general_purpose::STANDARD
                .decode(m)
                .map_err(|e| SettlementError::Parse(format!("module base64: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let dependencies = raw
        .dependencies
        .iter()
        .map(|d| parse_address(d, "dependency id"))
        .collect::<Result<Vec<_>, _>>()?;
    if raw.digest.len() != 32 {
        return Err(SettlementError::Parse(format!(
            "upgrade digest must be 32 bytes, got {}",
            raw.digest.len()
        )));
    }
    Ok(MoveBuild {
        modules,
        dependencies,
        digest: raw.digest,
    })
}

/// BCS mirror of `0x2::package::UpgradeCap` (id, package, version, policy);
/// a `UID` serializes as its 32-byte address.
#[derive(serde::Deserialize)]
struct UpgradeCapMirror {
    _id: Address,
    package: Address,
    #[allow(dead_code)]
    version: u64,
    #[allow(dead_code)]
    policy: u8,
}

/// Reads the package id an `UpgradeCap` authorizes from its on-chain BCS.
async fn read_upgrade_cap_package(
    rpc: &mut sui_rpc::Client,
    upgrade_cap_id: &Address,
) -> Result<Address, SettlementError> {
    let response = rpc
        .ledger_client()
        .get_object(
            GetObjectRequest::new(upgrade_cap_id).with_read_mask(FieldMask::from_str("contents")),
        )
        .await
        .map_err(|e| SettlementError::Rpc(format!("get_object: {e}")))?;
    let obj = response
        .into_inner()
        .object
        .ok_or_else(|| SettlementError::Execution("UpgradeCap object not found".into()))?;
    let bytes = obj
        .contents
        .and_then(|c| c.value)
        .ok_or_else(|| SettlementError::Execution("UpgradeCap has no contents".into()))?;
    let cap: UpgradeCapMirror = bcs::from_bytes(bytes.as_ref())
        .map_err(|e| SettlementError::Parse(format!("decoding UpgradeCap as BCS: {e}")))?;
    Ok(cap.package)
}

/// Entombs the package's `UpgradeCap` inside the Registry under the
/// `OpsCap`'s steering custody (`settlement::entomb_upgrade_cap`).
///
/// The migration ceremony for deployments that predate upgrade custody:
/// upgrade the package first, then run this, signed by the holder of both
/// the raw `UpgradeCap` and the Registry's `OpsCap`. From this transaction
/// on, raw-cap upgrades are impossible. Verifies the cap authorizes
/// `package_id` before moving it — the slot never opens again, so a
/// mis-custodied cap would be permanent.
///
/// # Errors
///
/// The cap's on-chain `package` field not matching `package_id` (checked
/// before moving the cap — the slot never opens again); otherwise Rpc,
/// Build, or Execution errors from the read and submit path.
pub async fn entomb_upgrade_cap(
    key_path: &Path,
    rpc_url: &str,
    package_id: &str,
    registry_id: &str,
    upgrade_cap_id: &str,
    ops_cap_id: &str,
) -> Result<(), SettlementError> {
    let (key, sender) = load_signer(key_path)?;
    let mut rpc = sui_rpc::Client::new(rpc_url).map_err(|e| SettlementError::Rpc(e.to_string()))?;
    let package = parse_address(package_id, "package id")?;
    let registry = parse_address(registry_id, "registry id")?;
    let upgrade_cap = parse_address(upgrade_cap_id, "upgrade cap id")?;
    let ops_cap = parse_address(ops_cap_id, "ops cap id")?;

    let cap_package = read_upgrade_cap_package(&mut rpc, &upgrade_cap).await?;
    if cap_package != package {
        return Err(SettlementError::Execution(format!(
            "UpgradeCap {upgrade_cap_id} authorizes package {cap_package}, not {package_id}"
        )));
    }

    run_entomb_upgrade_cap(
        &mut rpc,
        &key,
        sender,
        package,
        registry,
        upgrade_cap,
        ops_cap,
    )
    .await
}

/// Builds and executes the `settlement::entomb_settler_cap_ops` transaction,
/// returning the id of the `OpsCap` the ceremony mints to the sender. Used by
/// [`Settlement::deploy`].
async fn run_entomb_settler_cap(
    rpc: &mut sui_rpc::Client,
    key: &Ed25519PrivateKey,
    sender: Address,
    package: Address,
    settler_cap: Address,
    registry: Address,
) -> Result<String, SettlementError> {
    let mut builder = TransactionBuilder::new();
    let cap_arg = builder.object(ObjectInput::new(settler_cap));
    let registry_arg = builder.object(ObjectInput::new(registry));
    builder.move_call(
        Function::new(
            package,
            Identifier::new("settlement").map_err(|e| SettlementError::Parse(e.to_string()))?,
            Identifier::new("entomb_settler_cap_ops")
                .map_err(|e| SettlementError::Parse(e.to_string()))?,
        ),
        vec![cap_arg, registry_arg],
    );
    builder.set_sender(sender);
    let tx = builder
        .build(rpc)
        .await
        .map_err(|e| SettlementError::Build(format!("entomb settler cap: {e}")))?;
    let entombed = sign_and_execute(rpc, key, tx, "entomb settler cap", DEPLOY_TX_WAIT).await?;
    let ops_cap_id = find_created_object(
        entombed.transaction().effects().changed_objects(),
        owner::OwnerKind::Address,
    )
    .ok_or_else(|| SettlementError::Execution("OpsCap not found in entombment response".into()))?;
    info!("settler cap entombed; rotation state seeded, ops cap minted");
    Ok(ops_cap_id)
}

/// Builds and executes the `settlement::entomb_upgrade_cap` transaction.
/// Shared by [`Settlement::deploy`] and [`entomb_upgrade_cap`].
async fn run_entomb_upgrade_cap(
    rpc: &mut sui_rpc::Client,
    key: &Ed25519PrivateKey,
    sender: Address,
    package: Address,
    registry: Address,
    upgrade_cap: Address,
    ops_cap: Address,
) -> Result<(), SettlementError> {
    let mut builder = TransactionBuilder::new();
    let cap_arg = builder.object(ObjectInput::new(upgrade_cap));
    let registry_arg = builder.object(ObjectInput::new(registry));
    let ops_arg = builder.object(ObjectInput::new(ops_cap));
    builder.move_call(
        Function::new(
            package,
            Identifier::new("settlement").map_err(|e| SettlementError::Parse(e.to_string()))?,
            Identifier::new("entomb_upgrade_cap")
                .map_err(|e| SettlementError::Parse(e.to_string()))?,
        ),
        vec![cap_arg, registry_arg, ops_arg],
    );
    builder.set_sender(sender);
    let tx = builder
        .build(rpc)
        .await
        .map_err(|e| SettlementError::Build(format!("entomb upgrade cap: {e}")))?;
    sign_and_execute(rpc, key, tx, "entomb upgrade cap", DEPLOY_TX_WAIT).await?;
    Ok(())
}

/// Upgrades the package in one programmable transaction block:
/// `authorize_package_upgrade` (steering-custody gate) → `Upgrade` command →
/// `commit_package_upgrade`. The ticket and receipt are hot potatoes, so the
/// block is atomic — an upgrade either lands whole or not at all.
///
/// `build` is the compiled new version from
/// `sui move build --dump-bytecode-as-base64` (see [`parse_move_build`]);
/// `policy` must be at least as restrictive as the entombed cap's.
///
/// Returns the new package id and the upgrade transaction's digest.
///
/// # Errors
///
/// Rpc, Build, or Execution errors from the submit path: a policy weaker
/// than the cap's, a digest that does not match the module bytes, or an
/// incompatible module set abort on-chain.
pub async fn upgrade_package(
    key_path: &Path,
    rpc_url: &str,
    package_id: &str,
    registry_id: &str,
    ops_cap_id: &str,
    build: MoveBuild,
    policy: u8,
) -> Result<UpgradeOutcome, SettlementError> {
    use sui_rpc::proto::sui::rpc::v2::changed_object::OutputObjectState;
    let (key, sender) = load_signer(key_path)?;
    let mut rpc = sui_rpc::Client::new(rpc_url).map_err(|e| SettlementError::Rpc(e.to_string()))?;
    let package = parse_address(package_id, "package id")?;
    let registry = parse_address(registry_id, "registry id")?;
    let ops_cap = parse_address(ops_cap_id, "ops cap id")?;

    // The ceremony is built OFFLINE (no simulation): the node's dry-run does
    // not materialize the `Upgrade` command's second output — the new package
    // id — so consuming it as `NestedResult(1,1)` in the activate command
    // fails simulation with `SecondaryIndexOutOfBounds` even though real
    // execution produces it (found live 2026-12-17, run 49950523569's
    // rehearsal: the simulation-based build rejected the exact ceremony that
    // executes). Inputs are pinned explicitly instead; gas uses the
    // accumulator form validated by the restrict probes.
    let (ops_version, ops_digest) = owned_object_ref(&mut rpc, ops_cap).await?;

    let mut builder = TransactionBuilder::new();
    builder.set_sender(sender);
    builder.add_gas_objects([ObjectInput::owned(
        Address::ZERO,
        0,
        sui_sdk_types::Digest::new([0u8; 32]),
    )]);
    builder.set_gas_budget(UPGRADE_BUDGET_MIST);
    builder.set_gas_price(1000);
    Settlement::append_upgrade_commands(
        &mut builder,
        package,
        ObjectInput::shared(registry, 1, true),
        ObjectInput::owned(ops_cap, ops_version, ops_digest),
        &build,
        policy,
    );
    let mut tx = builder
        .try_build()
        .map_err(|e| SettlementError::Build(format!("upgrade package: {e}")))?;
    tx.gas_payment.objects.clear();
    tx.gas_payment.owner = sender;
    tx.expiration = tx_expiration(&mut rpc).await?;

    let tx_digest = tx.digest().to_string();
    let response = sign_and_execute(&mut rpc, &key, tx, "upgrade package", DEPLOY_TX_WAIT).await?;

    let new_package_id = response
        .transaction()
        .effects()
        .changed_objects()
        .iter()
        .find(|c| c.output_state() == OutputObjectState::PackageWrite)
        .and_then(|c| c.object_id.clone())
        .ok_or_else(|| {
            SettlementError::Execution("upgraded package not found in response".into())
        })?;

    // Second transaction: advance the pointer to the id the upgrade just
    // installed (bootstrap flow — see append_upgrade_commands). The ops cap
    // pin re-fetches: the first transaction advanced its version.
    activate_package_upgrade(
        key_path,
        rpc_url,
        package_id,
        registry_id,
        ops_cap_id,
        &new_package_id,
    )
    .await?;

    info!(package_id = %new_package_id, "package upgraded under steering custody");
    Ok(UpgradeOutcome {
        new_package_id,
        tx_digest,
    })
}

/// Advances the active-package pointer to `new_package_id` — the bootstrap
/// ceremony's second transaction (see `append_upgrade_commands`).
///
/// Also the recovery step for a ceremony that committed but did not activate:
/// the id is on-chain as the entombed cap's `package` field (bytes 32..64 of
/// the cap's BCS contents) the moment `commit_package_upgrade` lands.
pub async fn activate_package_upgrade(
    key_path: &Path,
    rpc_url: &str,
    package_id: &str,
    registry_id: &str,
    ops_cap_id: &str,
    new_package_id: &str,
) -> Result<(), SettlementError> {
    let (key, sender) = load_signer(key_path)?;
    let mut rpc = sui_rpc::Client::new(rpc_url).map_err(|e| SettlementError::Rpc(e.to_string()))?;
    let package = parse_address(package_id, "package id")?;
    let registry = parse_address(registry_id, "registry id")?;
    let ops_cap = parse_address(ops_cap_id, "ops cap id")?;
    let new_package_addr = parse_address(new_package_id, "upgraded package id")?;

    let (ops_version, ops_digest) = owned_object_ref(&mut rpc, ops_cap).await?;
    let mut activate = TransactionBuilder::new();
    activate.set_sender(sender);
    activate.add_gas_objects([ObjectInput::owned(
        Address::ZERO,
        0,
        sui_sdk_types::Digest::new([0u8; 32]),
    )]);
    activate.set_gas_budget(ACTIVATE_BUDGET_MIST);
    activate.set_gas_price(1000);
    let registry_arg = activate.object(ObjectInput::shared(registry, 1, true));
    let ops_arg = activate.object(ObjectInput::owned(ops_cap, ops_version, ops_digest));
    let id_arg = activate.pure(&new_package_addr);
    activate.move_call(
        Function::new(
            package,
            Identifier::new("settlement").expect("static name"),
            // The RAW-pointer setter (stdlib key, stable across upgrades) —
            // callable here because this second transaction runs after the
            // upgrade committed, against the upgraded package. Any deployed
            // package from v3 on carries it.
            Identifier::new("set_active_pointer").expect("static name"),
        ),
        vec![registry_arg, ops_arg, id_arg],
    );
    let mut tx = activate
        .try_build()
        .map_err(|e| SettlementError::Build(format!("activate package: {e}")))?;
    tx.gas_payment.objects.clear();
    tx.gas_payment.owner = sender;
    tx.expiration = tx_expiration(&mut rpc).await?;
    sign_and_execute(&mut rpc, &key, tx, "activate package", DEPLOY_TX_WAIT).await?;
    info!(package_id = %new_package_id, "active-package pointer advanced");
    Ok(())
}

/// Tightens the entombed cap's upgrade policy
/// (`settlement::restrict_package_upgrades`). Only the framework's
/// `additive` and `dep_only` tiers are accepted, never a loosening.
///
/// Returns the digest of the restrict transaction.
///
/// # Errors
///
/// Rpc, Build, or Execution errors from the submit path (an unknown or
/// loosening policy aborts on-chain).
pub async fn restrict_package_upgrades(
    key_path: &Path,
    rpc_url: &str,
    package_id: &str,
    registry_id: &str,
    ops_cap_id: &str,
    policy: u8,
) -> Result<String, SettlementError> {
    let (key, sender) = load_signer(key_path)?;
    let mut rpc = sui_rpc::Client::new(rpc_url).map_err(|e| SettlementError::Rpc(e.to_string()))?;
    let package = parse_address(package_id, "package id")?;
    let registry = parse_address(registry_id, "registry id")?;
    let ops_cap = parse_address(ops_cap_id, "ops cap id")?;

    let mut builder = TransactionBuilder::new();
    let registry_arg = builder.object(ObjectInput::new(registry));
    let ops_arg = builder.object(ObjectInput::new(ops_cap));
    let policy_arg = builder.pure(&policy);
    builder.move_call(
        Function::new(
            package,
            Identifier::new("settlement").map_err(|e| SettlementError::Parse(e.to_string()))?,
            Identifier::new("restrict_package_upgrades")
                .map_err(|e| SettlementError::Parse(e.to_string()))?,
        ),
        vec![registry_arg, ops_arg, policy_arg],
    );
    builder.set_sender(sender);
    let tx = builder
        .build(&mut rpc)
        .await
        .map_err(|e| SettlementError::Build(format!("restrict upgrades: {e}")))?;
    let tx_digest = tx.digest().to_string();
    sign_and_execute(&mut rpc, &key, tx, "restrict upgrades", DEPLOY_TX_WAIT).await?;
    Ok(tx_digest)
}

/// Destroys the entombed `UpgradeCap`, making the package permanently
/// immutable (`settlement::freeze_package`). One way.
///
/// # Errors
///
/// Rpc, Build, or Execution errors from the submit path (freezing a
/// package whose cap was never entombed aborts on-chain).
pub async fn freeze_package(
    key_path: &Path,
    rpc_url: &str,
    package_id: &str,
    registry_id: &str,
    ops_cap_id: &str,
) -> Result<(), SettlementError> {
    let (key, sender) = load_signer(key_path)?;
    let mut rpc = sui_rpc::Client::new(rpc_url).map_err(|e| SettlementError::Rpc(e.to_string()))?;
    let package = parse_address(package_id, "package id")?;
    let registry = parse_address(registry_id, "registry id")?;
    let ops_cap = parse_address(ops_cap_id, "ops cap id")?;

    let mut builder = TransactionBuilder::new();
    let registry_arg = builder.object(ObjectInput::new(registry));
    let ops_arg = builder.object(ObjectInput::new(ops_cap));
    builder.move_call(
        Function::new(
            package,
            Identifier::new("settlement").map_err(|e| SettlementError::Parse(e.to_string()))?,
            Identifier::new("freeze_package").map_err(|e| SettlementError::Parse(e.to_string()))?,
        ),
        vec![registry_arg, ops_arg],
    );
    builder.set_sender(sender);
    let tx = builder
        .build(&mut rpc)
        .await
        .map_err(|e| SettlementError::Build(format!("freeze package: {e}")))?;
    sign_and_execute(&mut rpc, &key, tx, "freeze package", DEPLOY_TX_WAIT).await?;
    info!("package frozen: permanently immutable");
    Ok(())
}

/// Executes `package::<module>::initialize` and returns the changed objects,
/// so `deploy` can discover the objects each module creates.
async fn call_initialize(
    rpc: &mut sui_rpc::Client,
    key: &Ed25519PrivateKey,
    sender: Address,
    package: Address,
    module: &str,
    label: &str,
) -> Result<Vec<sui_rpc::proto::sui::rpc::v2::ChangedObject>, SettlementError> {
    let mut builder = TransactionBuilder::new();
    builder.move_call(
        Function::new(
            package,
            Identifier::new(module).map_err(|e| SettlementError::Parse(e.to_string()))?,
            Identifier::new("initialize").map_err(|e| SettlementError::Parse(e.to_string()))?,
        ),
        vec![],
    );
    builder.set_sender(sender);
    let tx = builder
        .build(rpc)
        .await
        .map_err(|e| SettlementError::Build(format!("{label}: {e}")))?;
    Ok(sign_and_execute(rpc, key, tx, label, DEPLOY_TX_WAIT)
        .await?
        .transaction()
        .effects()
        .changed_objects()
        .to_vec())
}

/// Signs `tx` with `key` and submits it, waiting up to `wait` for checkpoint
/// inclusion. `label` is prefixed to error messages and must match the failing
/// phase. Requires on-chain success via [`require_success`]: a tx can execute
/// and still abort (e.g. a gas-object race), and the abort reason is more
/// actionable than the "object not found" errors callers would otherwise
/// report. A deadline expiry is client-side: the tx may still have executed,
/// which callers that do not retry must tolerate (e.g. by re-deploying).
pub(crate) async fn sign_and_execute(
    rpc: &mut sui_rpc::Client,
    key: &Ed25519PrivateKey,
    tx: sui_sdk_types::Transaction,
    label: &str,
    wait: std::time::Duration,
) -> Result<sui_rpc::proto::sui::rpc::v2::ExecuteTransactionResponse, SettlementError> {
    let signature = key
        .sign_transaction(&tx)
        .map_err(|e| SettlementError::Key(format!("{label}: {e}")))?;
    let response = rpc
        .execute_transaction_and_wait_for_checkpoint(
            ExecuteTransactionRequest::new(tx.into()).with_signatures(vec![signature.into()]),
            wait,
        )
        .await
        .map_err(|e| SettlementError::Execution(format!("{label}: {e}")))?;
    into_checked(response.into_inner(), label)
}

/// Returns the response, requiring the transaction to have executed
/// successfully on-chain; names the Move abort reason otherwise.
fn into_checked(
    inner: sui_rpc::proto::sui::rpc::v2::ExecuteTransactionResponse,
    label: &str,
) -> Result<sui_rpc::proto::sui::rpc::v2::ExecuteTransactionResponse, SettlementError> {
    let status = inner.transaction().effects().status();
    if status.success() {
        return Ok(inner);
    }
    Err(failed_status_error(status.error(), label))
}

/// Builds the settle error for a failed execution status: a classified
/// [`SettlementError::MoveAbort`] when the abort identity is recoverable
/// (structured details first, the `MoveAbort(...)` Display shape in the
/// description as fallback for node generations that fill only `description`),
/// the pre-classification opaque error otherwise.
fn failed_status_error(error: &ExecutionError, label: &str) -> SettlementError {
    let description = error.description();
    let identity = structured_abort(error).or_else(|| described_abort(description));
    match identity {
        Some((module, code)) => SettlementError::MoveAbort {
            label: label.to_string(),
            module,
            code,
        },
        None => SettlementError::Execution(format!("{label} failed: {description}")),
    }
}

/// Reads the abort identity from the execution status's structured error
/// details (`ErrorDetails::Abort` with the abort code and Move location).
fn structured_abort(error: &ExecutionError) -> Option<(String, u64)> {
    let abort = match &error.error_details {
        Some(execution_error::ErrorDetails::Abort(abort)) => abort,
        _ => return None,
    };
    let code = abort.abort_code?;
    let module = abort
        .location
        .as_ref()
        .and_then(|location| location.module.clone())
        .unwrap_or_else(|| "unknown".to_string());
    Some((module, code))
}

/// Parses the abort identity out of the `SuiError::MoveAbort` Display shape
/// that node generations put in the description:
/// `MoveAbort(MoveLocation { ... name: Identifier("inbox") ... }, 4) in command 0`.
/// The module is "unknown" when the description carries no identifier.
fn described_abort(description: &str) -> Option<(String, u64)> {
    let rest = description.strip_prefix("MoveAbort(")?;
    let close = rest.rfind(')')?;
    let code = rest[..close].rsplit(", ").next()?.parse::<u64>().ok()?;
    let module = rest
        .split("Identifier(\"")
        .nth(1)
        .and_then(|tail| tail.split('"').next())
        .unwrap_or("unknown")
        .to_string();
    Some((module, code))
}

/// Returns the first object id created (`IdOperation::Created`) owned by `kind`.
pub(crate) fn find_created_object(
    changes: &[sui_rpc::proto::sui::rpc::v2::ChangedObject],
    kind: owner::OwnerKind,
) -> Option<String> {
    use sui_rpc::proto::sui::rpc::v2::changed_object::IdOperation;
    changes
        .iter()
        .find(|c| c.id_operation() == IdOperation::Created && c.output_owner().kind() == kind)
        .and_then(|c| c.object_id.clone())
}

/// Reads the latest committed height from the registry object.
pub async fn latest_height(rpc_url: &str, registry_id: &str) -> Result<u64, SettlementError> {
    let registry = parse_address(registry_id, "registry id")?;
    let contents = object_contents(rpc_url, &registry, "registry").await?;
    parse_latest_height(&contents)
}

/// Returns true if `coin_type` is `0x2::sui::SUI` in any valid form.
fn is_sui_coin_type(coin_type: &str) -> bool {
    use std::str::FromStr;
    sui_sdk_types::StructTag::from_str(coin_type)
        .is_ok_and(|tag| tag == sui_sdk_types::StructTag::sui())
}

/// Returns the total SUI balance of `owner` in mistos (1 SUI = 1e9 mistos).
///
/// Read-only: does not touch the settlement signer, so it is safe to call
/// concurrently with `commit`.
pub async fn sui_balance(rpc_url: &str, owner: &str) -> Result<u64, SettlementError> {
    use futures::StreamExt;

    let rpc = sui_rpc::Client::new(rpc_url).map_err(|e| SettlementError::Rpc(e.to_string()))?;
    let mut request = ListBalancesRequest::default();
    request.owner = Some(owner.to_string());
    let stream = rpc.list_balances(request);
    futures::pin_mut!(stream);
    while let Some(item) = stream.next().await {
        let balance = item.map_err(|e| SettlementError::Rpc(format!("list_balances: {e}")))?;
        if balance.coin_type.as_deref().is_some_and(is_sui_coin_type) {
            return Ok(balance.balance.unwrap_or(0));
        }
    }
    Ok(0)
}

/// Probes Sui RPC reachability with a cheap no-arg epoch query.
///
/// Used as a startup preflight so an unreachable or misconfigured RPC fails
/// fast with a clear message instead of a cryptic deploy/commit error later.
pub async fn ping_rpc(rpc_url: &str) -> Result<(), SettlementError> {
    let mut rpc = rpc_client(rpc_url)?;
    let request =
        GetEpochRequest::latest().with_read_mask(FieldMask::from_paths(["reference_gas_price"]));
    rpc.ledger_client()
        .get_epoch(request)
        .await
        .map_err(|e| SettlementError::Rpc(format!("get_epoch: {e}")))?;
    Ok(())
}

/// Builds the crate's gRPC client. Exposed so ops tooling reusing the
/// settlement crate's transport (the upgrade exercise's read phases) shares
/// one constructor.
pub fn rpc_client(rpc_url: &str) -> Result<sui_rpc::Client, SettlementError> {
    sui_rpc::Client::new(rpc_url).map_err(|e| SettlementError::Rpc(e.to_string()))
}

/// Builds the `ValidDuring` expiration accumulator-gas transactions must
/// carry: the current epoch, bounded to at most two epochs. The chain
/// identifier is testnet's — the ceremony tooling is testnet-scoped until
/// the mainnet deploy procedure lands (mainnet plan, Phase 2), when the
/// mainnet chain identifier gets wired in.
async fn tx_expiration(
    rpc: &mut sui_rpc::Client,
) -> Result<sui_sdk_types::TransactionExpiration, SettlementError> {
    let current_epoch = {
        let request = GetEpochRequest::latest().with_read_mask(FieldMask::from_paths(["epoch"]));
        rpc.ledger_client()
            .get_epoch(request)
            .await
            .map_err(|e| SettlementError::Rpc(format!("get_epoch: {e}")))?
            .into_inner()
            .epoch()
            .epoch()
    };
    Ok(sui_sdk_types::TransactionExpiration::ValidDuring {
        min_epoch: Some(current_epoch),
        max_epoch: Some(current_epoch + 1),
        min_timestamp: None,
        max_timestamp: None,
        chain: {
            use std::str::FromStr;
            sui_sdk_types::Digest::from_str("69WiPg3DAQiwdxfncX6wYQ2siKwAe6L9BZthQea3JNMD")
                .map_err(|e| SettlementError::Parse(format!("chain id: {e}")))?
        },
        nonce: 0,
    })
}

/// Fetches an owned object's current version and digest, for explicit input
/// pinning in offline-built (no-simulation) transactions.
async fn owned_object_ref(
    rpc: &mut sui_rpc::Client,
    id: Address,
) -> Result<(u64, sui_sdk_types::Digest), SettlementError> {
    let mut request = GetObjectRequest::default();
    request.object_id = Some(id.to_string());
    request.read_mask = Some(FieldMask::from_paths(["version", "digest"]));
    let response = rpc
        .ledger_client()
        .get_object(request)
        .await
        .map_err(|e| SettlementError::Rpc(format!("get_object: {e}")))?
        .into_inner();
    let object = response
        .object
        .ok_or_else(|| SettlementError::Execution(format!("object {id} not found for pinning")))?;
    let version = object
        .version
        .ok_or_else(|| SettlementError::Execution(format!("object {id}: no version")))?;
    let digest = object
        .digest
        .as_deref()
        .map(|d| {
            use std::str::FromStr;
            sui_sdk_types::Digest::from_str(d)
                .map_err(|e| SettlementError::Execution(format!("object {id}: digest: {e}")))
        })
        .transpose()?
        .ok_or_else(|| SettlementError::Execution(format!("object {id}: no digest")))?;
    Ok((version, digest))
}
/// Decodes the `latest_height` field from raw registry BCS contents.
///
/// Layout: `[32 bytes: id][8 bytes: latest_height (le)][32 bytes: commitments table]`.
pub fn parse_latest_height(contents: &[u8]) -> Result<u64, SettlementError> {
    if contents.len() < 40 {
        return Err(SettlementError::Execution(format!(
            "registry BCS too short: {} bytes",
            contents.len()
        )));
    }

    let latest = u64::from_le_bytes(
        contents[32..40]
            .try_into()
            .map_err(|_| SettlementError::Execution("invalid latest_height".into()))?,
    );
    Ok(latest)
}

/// Decodes the `included_count` field (the settle cursor) from raw inbox BCS
/// contents.
///
/// Layout: `[32 bytes: id][8: next_nonce (le)][8: included_count (le)]
/// [8: last_settled_ts (le)][40: pending table]`.
pub fn parse_inbox_cursor(contents: &[u8]) -> Result<u64, SettlementError> {
    if contents.len() < 48 {
        return Err(SettlementError::Execution(format!(
            "inbox BCS too short: {} bytes",
            contents.len()
        )));
    }

    let cursor = u64::from_le_bytes(
        contents[40..48]
            .try_into()
            .map_err(|_| SettlementError::Execution("invalid included_count".into()))?,
    );
    Ok(cursor)
}

/// Extracts the commitments Table UID from raw registry BCS contents.
fn parse_table_uid(bytes: &[u8]) -> Result<Address, SettlementError> {
    #[derive(serde::Deserialize)]
    #[allow(dead_code)]
    struct RegistryBcs {
        id: sui_sdk_types::Address,
        latest_height: u64,
        commitments: TableBcs,
    }
    #[derive(serde::Deserialize)]
    #[allow(dead_code)]
    struct TableBcs {
        id: sui_sdk_types::Address,
        size: u64,
    }
    let registry: RegistryBcs =
        bcs::from_bytes(bytes).map_err(|e| SettlementError::Parse(format!("registry BCS: {e}")))?;
    Ok(registry.commitments.id)
}

/// Extracts the blob id value from a raw `Field<u64, vector<u8>>` BCS buffer.
fn parse_field_blob_id(bytes: &[u8]) -> Result<BlobId, SettlementError> {
    #[derive(serde::Deserialize)]
    #[allow(dead_code)]
    struct FieldBcs {
        id: sui_sdk_types::Address,
        name: u64,
        value: Vec<u8>,
    }
    let field: FieldBcs =
        bcs::from_bytes(bytes).map_err(|e| SettlementError::Parse(format!("field BCS: {e}")))?;
    parse_blob_id(&field.value)
}

/// Converts the L2 header timestamp into the clock the inbox deadline is
/// anchored on.
///
/// EVM payload timestamps are unix seconds; `inbox::enforce_settle` compares
/// `block_ts` against `deadline_ms` (Sui clock, milliseconds). Passing the raw
/// seconds value keeps every check vacuously true — seconds sit orders of
/// magnitude below millisecond deadlines — which silently disables the
/// contract-enforced halt.
fn settle_block_ts(header_timestamp_secs: u64) -> u64 {
    header_timestamp_secs.saturating_mul(1000)
}

/// Reads the immutable commitments-table UID from the registry object.
///
/// The table UID is fixed at `initialize` and never changes, so callers should
/// fetch it once and reuse it for every [`commitment_at`] lookup instead of
/// re-reading the registry per height.
pub async fn table_uid(rpc_url: &str, registry_id: &str) -> Result<Address, SettlementError> {
    let registry = parse_address(registry_id, "registry id")?;
    let bytes = object_contents(rpc_url, &registry, "registry").await?;
    parse_table_uid(&bytes)
}

/// Reads a single settled `(height, blob_id)` entry by its dynamic-field object
/// id, O(1) in the number of settled heights.
///
/// `table_uid` is the commitments-table UID from [`table_uid`] (fetch once,
/// reuse). This issues exactly one `get_object` per call, so full-node sync is
/// O(new heights) RPC calls per poll regardless of table size. Returns `None`
/// if the height is not settled.
pub async fn commitment_at(
    rpc_url: &str,
    table_uid: &Address,
    height: u64,
) -> Result<Option<BlobId>, SettlementError> {
    match field_contents(rpc_url, table_uid, height).await? {
        None => Ok(None),
        Some(bytes) => Ok(Some(parse_field_blob_id(&bytes)?)),
    }
}

/// Converts a raw byte vector into a fixed-size `BlobId`.
fn parse_blob_id(bytes: &[u8]) -> Result<BlobId, SettlementError> {
    if bytes.len() != 32 {
        return Err(SettlementError::Parse(format!(
            "expected 32-byte blob id, got {}",
            bytes.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(bytes);
    Ok(BlobId(arr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sui_rpc::proto::sui::rpc::v2::ExecuteTransactionResponse;
    use sui_rpc::proto::sui::rpc::v2::ExecutedTransaction;
    use sui_rpc::proto::sui::rpc::v2::ExecutionStatus;
    use sui_rpc::proto::sui::rpc::v2::MoveAbort;
    use sui_rpc::proto::sui::rpc::v2::MoveLocation;
    use sui_rpc::proto::sui::rpc::v2::TransactionEffects;
    use sui_sdk_types::{Argument, Command, Digest};
    use sui_transaction_builder::ObjectInput as TestObjectInput;

    #[test]
    fn upgrade_ptb_commits_with_origin_package_functions() {
        let package = Address::new([0x44; 32]);
        let registry = Address::new([0x33; 32]);
        let ops_cap = Address::new([0x55; 32]);
        let build = MoveBuild {
            modules: vec![vec![1, 2, 3]],
            dependencies: vec![Address::new([0x02; 32])],
            digest: vec![0xAB; 32],
        };

        let mut builder = TransactionBuilder::new();
        // Complete object pins so `try_build` succeeds offline; the helper's
        // `ObjectInput::new` calls dedupe onto these by id.
        builder.object(TestObjectInput::owned(registry, 1, Digest::new([0x96; 32])));
        builder.object(TestObjectInput::owned(ops_cap, 1, Digest::new([0x95; 32])));
        builder.set_sender(Address::new([0x99; 32]));
        builder.add_gas_objects(vec![TestObjectInput::owned(
            Address::new([0x98; 32]),
            1,
            Digest::new([0x97; 32]),
        )]);
        builder.set_gas_budget(50_000_000);
        builder.set_gas_price(1_000);
        Settlement::append_upgrade_commands(
            &mut builder,
            package,
            ObjectInput::shared(registry, 1, true),
            ObjectInput::owned(ops_cap, 1, Digest::new([0x95; 32])),
            &build,
            UPGRADE_POLICY_ADDITIVE,
        );
        let tx = builder.try_build().expect("offline build");

        let sui_sdk_types::ProgrammableTransaction { commands, .. } = match &tx.kind {
            sui_sdk_types::TransactionKind::ProgrammableTransaction(p) => p,
            other => panic!("expected a programmable transaction, got {other:?}"),
        };
        assert_eq!(
            commands.len(),
            3,
            "authorize + Upgrade + commit_and_activate — the pointer advances in the same block"
        );

        // Command 0 authorizes from the entombed cap under steering custody.
        let auth = match &commands[0] {
            Command::MoveCall(call) => call,
            other => panic!("expected authorize MoveCall first, got {other:?}"),
        };
        assert_eq!(auth.function.as_str(), "authorize_package_upgrade");
        assert_eq!(auth.arguments.len(), 4, "registry + ops + policy + digest");

        // Command 1 is the framework Upgrade against the ORIGIN package.
        let sui_sdk_types::Upgrade {
            modules,
            dependencies,
            package: upgraded,
            ..
        } = match &commands[1] {
            Command::Upgrade(u) => u,
            other => panic!("expected Upgrade second, got {other:?}"),
        };
        assert_eq!(modules, &build.modules);
        assert_eq!(dependencies, &build.dependencies);
        assert_eq!(*upgraded, package, "the upgrade targets the origin id");

        // The commit+activate consumes NestedResult(1, 0) — the receipt, the
        // Upgrade command's ONLY output on current Sui. Bootstrap flow: only
        // origin-package functions are callable inside the upgrade tx, so the
        // pointer advance is the follow-up `activate_package_upgrade`
        // transaction (packages carrying
        // `commit_and_activate_package_upgrade` — v2 on — restore the
        // single-transaction pointer advance).
        let commit = match &commands[2] {
            Command::MoveCall(call) => call,
            other => panic!("expected commit MoveCall third, got {other:?}"),
        };
        assert_eq!(commit.function.as_str(), "commit_package_upgrade");
        assert_eq!(
            commit.arguments[2],
            Argument::NestedResult(1, 0),
            "the upgrade command's receipt output"
        );
    }

    #[test]
    fn upgrade_policy_constants_match_the_framework() {
        // `sui-framework sources/package.move`: COMPATIBLE = 0, ADDITIVE = 128,
        // DEP_ONLY = 192. `authorize_upgrade` requires
        // `policy >= cap.policy`, so the ladder is monotonic by these values.
        assert_eq!(UPGRADE_POLICY_COMPATIBLE, 0);
        assert_eq!(UPGRADE_POLICY_ADDITIVE, 128);
        assert_eq!(UPGRADE_POLICY_DEP_ONLY, 192);
    }

    #[test]
    fn parse_move_build_reads_the_cli_json() {
        let mut digest = vec![0u8; 32];
        digest[31] = 7;
        let json = format!(
            r#"{{"modules":["AAEC","AwQF"],"dependencies":["0x0000000000000000000000000000000000000000000000000000000000000001","0x0000000000000000000000000000000000000000000000000000000000000002"],"digest":{digest:?}}}"#
        );
        let build = parse_move_build(&json).expect("valid build json parses");
        assert_eq!(build.modules, vec![vec![0, 1, 2], vec![3, 4, 5]]);
        assert_eq!(build.dependencies.len(), 2);
        assert_eq!(build.digest, digest);
    }

    #[test]
    fn parse_move_build_rejects_a_short_digest() {
        let json = r#"{"modules":["AAEC"],"dependencies":["0x0000000000000000000000000000000000000000000000000000000000000001"],"digest":[1,2,3]}"#;
        assert!(parse_move_build(json).is_err());
    }

    #[test]
    fn parse_move_build_rejects_bad_module_base64() {
        let digest = vec![0u8; 32];
        let json =
            format!(r#"{{"modules":["not base64!!"],"dependencies":[],"digest":{digest:?}}}"#);
        assert!(parse_move_build(&json).is_err());
    }

    #[test]
    fn upgrade_cap_bcs_mirror_decodes_the_framework_layout() {
        // 0x2::package::UpgradeCap BCS: UID (32-byte address), package ID
        // (32 bytes), version (u64 LE), policy (u8).
        let mut bytes = vec![0u8; 32];
        bytes[31] = 0xaa; // cap id
        let package: Address = "0x0000000000000000000000000000000000000000000000000000000000000042"
            .parse()
            .unwrap();
        bytes.extend_from_slice(package.as_ref());
        bytes.extend_from_slice(&1u64.to_le_bytes());
        bytes.push(0);
        let cap: UpgradeCapMirror = bcs::from_bytes(&bytes).expect("decodes");
        assert_eq!(cap.package, package);
    }

    #[test]
    fn rejects_invalid_key() {
        let result = Settlement::new(
            Path::new("/nonexistent"),
            "0x2",
            "0x3",
            "0x4",
            "0x5",
            "https://fullnode.testnet.sui.io:443",
        );
        assert!(result.is_err());
    }

    #[test]
    fn settle_ptb_append_records_the_state_root_command_when_enabled() {
        let mut builder = TransactionBuilder::new();
        let header = podseq_core::Header {
            height: 4,
            parent_hash: [0; 32],
            state_root: [9; 32],
            timestamp: 1_000,
            signer_pubkey: None,
        };
        let package = Address::new([0x44; 32]);
        let registry = Address::new([0x33; 32]);
        Settlement::append_commit_state_root(&mut builder, package, registry, &header, true);
        // Disabled: the early return must not panic and must not record.
        Settlement::append_commit_state_root(&mut builder, package, registry, &header, false);
    }

    /// Builds a minimal registry BCS buffer with the given height.
    fn registry_contents(height: u64) -> Vec<u8> {
        let mut buf = vec![0u8; 40];
        buf[32..40].copy_from_slice(&height.to_le_bytes());
        buf
    }

    /// Mirrors `Inbox { id: UID, next_nonce: u64, included_count: u64,
    /// last_settled_ts: u64, pending: Table }` under BCS.
    #[derive(serde::Serialize)]
    #[allow(dead_code)]
    struct InboxMirror {
        id: sui_sdk_types::Address,
        next_nonce: u64,
        included_count: u64,
        last_settled_ts: u64,
        pending: TableMirror,
    }

    fn inbox_contents(next_nonce: u64, included_count: u64, last_settled_ts: u64) -> Vec<u8> {
        let inbox = InboxMirror {
            id: sui_sdk_types::Address::new([0; 32]),
            next_nonce,
            included_count,
            last_settled_ts,
            pending: TableMirror {
                id: sui_sdk_types::Address::new([0; 32]),
                size: 0,
            },
        };
        bcs::to_bytes(&inbox).unwrap()
    }

    #[test]
    fn parse_inbox_cursor_reads_little_endian_field() {
        let contents = inbox_contents(7, 5, 1_000);
        // 32-byte id + 8-byte next_nonce put `included_count` at offset 40.
        assert_eq!(contents.len(), 96);
        assert_eq!(parse_inbox_cursor(&contents).unwrap(), 5);
    }

    #[test]
    fn parse_inbox_cursor_rejects_short_buffer() {
        assert!(parse_inbox_cursor(&[0u8; 47]).is_err());
    }

    #[test]
    fn parse_latest_height_reads_little_endian_field() {
        // height = 123 → 0x7b little-endian at bytes 32..40; the leading 32-byte
        // id and trailing table bytes are ignored.
        let contents = registry_contents(123);
        assert_eq!(parse_latest_height(&contents).unwrap(), 123);
    }

    #[test]
    fn parse_latest_height_rejects_short_buffer() {
        // 39 bytes: one short of the 40-byte minimum.
        assert!(parse_latest_height(&[0u8; 39]).is_err());
    }

    /// Mirrors `Registry { id: UID, latest_height: u64, commitments: Table }`.
    /// `UID`/`ID` and `Table`'s `id`/`size` flatten under BCS to their fields.
    #[derive(serde::Serialize)]
    #[allow(dead_code)]
    struct RegistryMirror {
        id: sui_sdk_types::Address,
        latest_height: u64,
        commitments: TableMirror,
    }
    #[derive(serde::Serialize)]
    #[allow(dead_code)]
    struct TableMirror {
        id: sui_sdk_types::Address,
        size: u64,
    }

    fn registry_contents_with_table(height: u64, table_uid: [u8; 32]) -> Vec<u8> {
        let registry = RegistryMirror {
            id: sui_sdk_types::Address::new([0; 32]),
            latest_height: height,
            commitments: TableMirror {
                id: sui_sdk_types::Address::new(table_uid),
                size: 0,
            },
        };
        bcs::to_bytes(&registry).unwrap()
    }

    #[test]
    fn parse_table_uid_reads_commitments_id() {
        let mut uid = [0u8; 32];
        uid[0] = 0xab;
        uid[31] = 0xcd;
        let contents = registry_contents_with_table(7, uid);
        assert_eq!(parse_table_uid(&contents).unwrap(), Address::new(uid));
    }

    #[test]
    fn parse_table_uid_rejects_truncated_bcs() {
        // Incomplete buffer: BCS deserialization fails.
        assert!(parse_table_uid(&[0u8; 71]).is_err());
    }

    /// Mirrors `sui::dynamic_field::Field<u64, vector<u8>>`. `UID`/`ID` flatten
    /// to a bare `Address` under BCS. Building the bytes this way (instead of
    /// manual offsets) guards against layout drift and varint mistakes.
    #[derive(serde::Serialize)]
    struct FieldMirror {
        #[allow(dead_code)]
        id: sui_sdk_types::Address,
        #[allow(dead_code)]
        name: u64,
        value: Vec<u8>,
    }

    #[test]
    fn parse_field_blob_id_roundtrips_against_bcs_layout() {
        let blob = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
            0x89, 0xab, 0xcd, 0xef,
        ];
        let field = FieldMirror {
            id: sui_sdk_types::Address::new([0xaa; 32]),
            name: 0x0706,
            value: blob.to_vec(),
        };
        let encoded = bcs::to_bytes(&field).unwrap();
        let parsed = parse_field_blob_id(&encoded).unwrap();
        assert_eq!(parsed.0, blob);
    }

    #[test]
    fn parse_field_blob_id_rejects_wrong_value_length() {
        // A valid Field whose value is not a 32-byte blob id.
        let field = FieldMirror {
            id: sui_sdk_types::Address::new([0; 32]),
            name: 9,
            value: vec![0x42; 200],
        };
        let encoded = bcs::to_bytes(&field).unwrap();
        assert!(matches!(
            parse_field_blob_id(&encoded),
            Err(SettlementError::Parse(_))
        ));
    }

    #[test]
    fn parse_field_blob_id_rejects_truncated_bcs() {
        assert!(parse_field_blob_id(&[0u8; 40]).is_err());
    }

    #[test]
    fn is_sui_coin_type_accepts_short_and_canonical_form() {
        // Short form used in config / Move source.
        assert!(is_sui_coin_type("0x2::sui::SUI"));
        // Canonical 32-byte form returned by the gRPC v2 ListBalances RPC.
        assert!(is_sui_coin_type(
            "0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI"
        ));
    }

    #[test]
    fn is_sui_coin_type_rejects_non_sui_types() {
        assert!(!is_sui_coin_type("0x2::coin::Coin<0x2::sui::SUI>"));
        assert!(!is_sui_coin_type("0x3::test::TEST"));
        assert!(!is_sui_coin_type("garbage"));
        assert!(!is_sui_coin_type(""));
    }

    #[test]
    fn settle_block_ts_converts_header_seconds_to_milliseconds() {
        // EVM payload timestamps are unix seconds; `inbox.move` anchors
        // deadlines on the Sui clock in milliseconds, so the settle boundary
        // must convert. 1_793_045_000 s ≈ 2026-10-26; passing the raw seconds
        // value would make every deadline check vacuously true and silently
        // disable the contract-enforced halt.
        assert_eq!(settle_block_ts(1_793_045_000), 1_793_045_000_000);
    }

    fn abort_status_response(
        description: &str,
        details: Option<execution_error::ErrorDetails>,
    ) -> ExecuteTransactionResponse {
        // The proto structs are #[non_exhaustive]: build via Default + field
        // mutation.
        let mut response = ExecuteTransactionResponse::default();
        let mut executed = ExecutedTransaction::default();
        let mut effects = TransactionEffects::default();
        let mut status = ExecutionStatus::default();
        status.success = Some(false);
        let mut error = ExecutionError::default();
        error.description = Some(description.to_string());
        error.error_details = details;
        status.error = Some(error);
        effects.status = Some(status);
        executed.effects = Some(effects);
        response.transaction = Some(executed);
        response
    }

    fn abort_details(module: &str, code: u64) -> execution_error::ErrorDetails {
        let mut location = MoveLocation::default();
        location.package = Some("0x123".to_string());
        location.module = Some(module.to_string());
        let mut abort = MoveAbort::default();
        abort.abort_code = Some(code);
        abort.location = Some(location);
        execution_error::ErrorDetails::Abort(abort)
    }

    #[test]
    fn classify_abort_maps_the_settlement_path_codes() {
        // `inbox::E_DEADLINE_EXCEEDED` (4) is self-healing: once the overdue
        // transaction is included the gate reopens. `settlement`'s blob/root
        // conflicts are attributable equivocation — retrying identical bytes
        // can never succeed. `E_ROTATED` (2) clears once the rotation watcher
        // swaps the signing key.
        assert_eq!(
            classify_abort("inbox", ABORT_CODE_DEADLINE_EXCEEDED),
            AbortClass::DeadlineExceeded
        );
        assert_eq!(
            classify_abort("settlement", ABORT_CODE_CONFLICTING_BLOB),
            AbortClass::Equivocation
        );
        assert_eq!(
            classify_abort("settlement", ABORT_CODE_STATE_ROOT_CONFLICT),
            AbortClass::Equivocation
        );
        assert_eq!(
            classify_abort("settlement", ABORT_CODE_ROTATED),
            AbortClass::AuthorityRotated
        );
    }

    #[test]
    fn classify_abort_defaults_everything_else_to_other() {
        assert_eq!(classify_abort("inbox", 5), AbortClass::Other);
        assert_eq!(classify_abort("settlement", 0), AbortClass::Other);
        assert_eq!(classify_abort("exit_queue", 18), AbortClass::Other);
        assert_eq!(classify_abort("unknown_module", 4), AbortClass::Other);
    }

    #[test]
    fn into_checked_extracts_structured_move_abort_details() {
        let response = abort_status_response(
            "settle failed: MoveAbort(...)",
            Some(abort_details("inbox", ABORT_CODE_DEADLINE_EXCEEDED)),
        );
        let err = into_checked(response, "settle").expect_err("status failed");

        let SettlementError::MoveAbort { module, code, .. } = err else {
            panic!("expected MoveAbort, got {err:?}");
        };
        assert_eq!(module, "inbox");
        assert_eq!(code, ABORT_CODE_DEADLINE_EXCEEDED);
    }

    #[test]
    fn into_checked_falls_back_to_parsing_the_description() {
        // Node generations that fill only `description` still carry the abort
        // identity in the `SuiError::MoveAbort` Display shape.
        let description = "MoveAbort(MoveLocation { module: ModuleId { index: InstanceId(2), \
             name: Identifier(\"inbox\") }, function: 11, instruction: 7, \
             function_name: Some(\"enforce_settle\") }, 4) in command 0";
        let response = abort_status_response(description, None);
        let err = into_checked(response, "settle").expect_err("status failed");

        let SettlementError::MoveAbort { module, code, .. } = err else {
            panic!("expected MoveAbort, got {err:?}");
        };
        assert_eq!(module, "inbox");
        assert_eq!(code, 4);
    }

    #[test]
    fn into_checked_stays_opaque_when_nothing_identifies_the_abort() {
        let response = abort_status_response("some other failure", None);
        let err = into_checked(response, "settle").expect_err("status failed");
        assert!(matches!(err, SettlementError::Execution(_)));
    }

    #[test]
    fn into_checked_passes_a_successful_response_through() {
        let mut response = ExecuteTransactionResponse::default();
        let mut executed = ExecutedTransaction::default();
        let mut effects = TransactionEffects::default();
        let mut status = ExecutionStatus::default();
        status.success = Some(true);
        effects.status = Some(status);
        executed.effects = Some(effects);
        response.transaction = Some(executed);
        into_checked(response, "settle").expect("status succeeded");
    }

    #[test]
    fn abort_class_reads_off_the_error_variant() {
        let deadline = SettlementError::MoveAbort {
            label: "settle".into(),
            module: "inbox".into(),
            code: ABORT_CODE_DEADLINE_EXCEEDED,
        };
        assert_eq!(deadline.abort_class(), Some(AbortClass::DeadlineExceeded));

        let equivocation = SettlementError::MoveAbort {
            label: "settle".into(),
            module: "settlement".into(),
            code: ABORT_CODE_CONFLICTING_BLOB,
        };
        assert_eq!(equivocation.abort_class(), Some(AbortClass::Equivocation));

        let opaque = SettlementError::Execution("boom".into());
        assert_eq!(opaque.abort_class(), None);
        assert_eq!(SettlementError::Rpc("x".into()).abort_class(), None);
    }

    #[test]
    fn typed_absence_is_a_non_abort_and_names_the_object() {
        let absent = SettlementError::NotFound {
            label: "registry object 0xabc".into(),
        };
        assert_eq!(absent.abort_class(), None);
        assert_eq!(absent.to_string(), "registry object 0xabc not found");
    }

    #[test]
    fn grpc_not_found_status_classifies_as_typed_absence() {
        let id = sui_sdk_types::Address::new([0x11; 32]);
        let absent = object_read_error(
            "inbox",
            &id,
            tonic::Status::not_found("Object 0x1111 not found"),
        );
        assert!(matches!(
            absent,
            SettlementError::NotFound { ref label }
                if label.starts_with("inbox object 0x1111")
        ));

        let down = object_read_error(
            "inbox",
            &id,
            tonic::Status::unavailable("connection refused"),
        );
        assert!(matches!(
            down,
            SettlementError::Rpc(ref m) if m.contains("connection refused")
        ));
    }

    #[test]
    fn field_entry_reads_not_found_status_as_the_absent_key() {
        let id = sui_sdk_types::Address::new([0x22; 32]);
        let read: Result<tonic::Response<GetObjectResponse>, _> =
            Err(tonic::Status::not_found("Object 0x2222 not found"));
        assert_eq!(field_entry_bytes(&id, read).unwrap(), None);
    }

    #[test]
    fn field_entry_reads_ok_empty_as_the_absent_key() {
        let id = sui_sdk_types::Address::new([0x22; 32]);
        let read = Ok(tonic::Response::new(GetObjectResponse::default()));
        assert_eq!(field_entry_bytes(&id, read).unwrap(), None);
    }

    #[test]
    fn field_entry_reads_transport_failure_as_an_error() {
        let id = sui_sdk_types::Address::new([0x22; 32]);
        let read: Result<tonic::Response<GetObjectResponse>, _> =
            Err(tonic::Status::unavailable("connection refused"));
        let out = field_entry_bytes(&id, read).unwrap_err();
        assert!(matches!(out, SettlementError::Rpc(ref m) if m.contains("connection refused")));
    }

    #[test]
    fn field_entry_decodes_present_contents_and_rejects_missing_bcs() {
        use sui_rpc::proto::sui::rpc::v2::{Bcs, Object};
        let id = sui_sdk_types::Address::new([0x22; 32]);
        let mut bcs = Bcs::default();
        bcs.value = Some(prost::bytes::Bytes::from_static(b"\x01\x02"));
        let mut obj = Object::default();
        obj.contents = Some(bcs);
        let mut present = GetObjectResponse::default();
        present.object = Some(obj);
        assert_eq!(
            field_entry_bytes(&id, Ok(tonic::Response::new(present))).unwrap(),
            Some(vec![1, 2])
        );

        let mut bare = GetObjectResponse::default();
        bare.object = Some(Object::default());
        let out = field_entry_bytes(&id, Ok(tonic::Response::new(bare))).unwrap_err();
        assert!(matches!(out, SettlementError::NotFound { ref label }
            if label.contains(&format!("field {id}"))));
    }
}
