//! Sequencer-side force-inclusion integration.
//!
//! Wires `move/sources/inbox.move` into the block-building path
//! ([`crate::runner`]): a poller reads new inbox nonces over a mocked-able
//! transport and submits the raw transactions to Reth's pool, block building
//! marks which built block contains each forced transaction (idempotent,
//! persisted marker, mirroring the pending-block store), and settlement
//! refuses to run while a nonce is past its block deadline.
//!
//! Deadline model: the on-chain deadline is anchored on Sui clock ms; the
//! sequencer-side gate approximates it in L2 blocks (`first_seen_height +
//! deadline_blocks`, with `deadline_blocks` derived from the block time and
//! the on-chain inclusion window) so refusal happens before the settle call
//! is even built. Contract-side enforcement is the settlement entrypoint's
//! deadline check (see `docs/src/force-inclusion.md`).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{keccak256, Bytes, B256};
use anyhow::Context as _;
use podseq_sui::deadline::{parse_clock, SUI_CLOCK_ID};
use podseq_sui::inbox::{
    parse_inbox_status, parse_pending_tx, InboxReader, InboxTransport, SuiInboxTransport,
    WindowView, DEFAULT_WINDOW_MS,
};
use sui_sdk_types::Address;
use thiserror::Error;
use tracing::{debug, error, info, warn};

use crate::bridge::{send_raw_classified, RawSubmitError};
use crate::carrier::sign_carrier_tx;
pub use crate::carrier::CarrierSigner;
use crate::config::SuiConfig;
use crate::metrics::PodseqMetrics;
use crate::store::{InboxStore, NonceRecord, StoreError};
use podseq_sui::SettlementError;

/// Default inclusion window on chain (ms), mirrored from `podseq_sui::inbox`
/// (`DEFAULT_WINDOW_MS`, i.e. `inbox.move`'s `INCLUSION_WINDOW_MS`): a forced
/// transaction must be included in a block whose timestamp is at most this
/// many ms after submission. This is only the seed: with a configured
/// settlement package id the tracker re-derives the budget from the chain's
/// window on every sync (it is operator-adjustable).
pub const INCLUSION_WINDOW_MS: u64 = DEFAULT_WINDOW_MS;

/// Converts an on-chain inclusion window into a block budget for the
/// sequencer-side gate: ceil(window / block_time).
pub fn deadline_blocks_for(window_ms: u64, block_time_ms: u64) -> u64 {
    window_ms.div_ceil(block_time_ms.max(1))
}

/// Errors from the sequencer-side inbox tracker.
#[derive(Debug, Error)]
pub enum TrackerError {
    #[error("inbox transport: {0}")]
    Transport(#[from] podseq_sui::inbox::InboxError),
    #[error("inbox store: {0}")]
    Store(#[from] StoreError),
    #[error("corrupt inbox record: {0}")]
    Corrupt(String),
}

/// Verdict of the settlement gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaltCheck {
    /// Every tracked nonce is included or within its deadline: settle.
    Clear,
    /// A nonce passed its deadline without inclusion: refuse to settle.
    Halt {
        nonce: u64,
        deadline_height: u64,
        next_height: u64,
    },
}

/// One newly discovered forced transaction, ready for pool submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedSubmission {
    pub nonce: u64,
    pub tx_bytes: Vec<u8>,
    pub tx_hash: B256,
    /// keccak256 of the signed carrier transaction once one exists for this
    /// nonce: the pool rejected `tx_bytes` themselves, so inclusion can only
    /// arrive through the carrier. `None` until then.
    pub carrier_hash: Option<B256>,
    pub deadline_ms: u64,
    pub deadline_height: u64,
    pub first_seen_height: u64,
}

/// Tracks inbox nonces from chain to inclusion.
///
/// All state transitions go through [`InboxStore`] markers, so a crash at any
/// point re-derives the same state: submissions are persisted before the
/// transaction enters the pool (persist-before-settle), and inclusions are
/// persisted before the settle call that covers them.
///
/// The block budget is chain-derived: with a settlement package id
/// configured, every sync re-reads the inbox's inclusion window (operator
/// adjustable: narrowings apply immediately, widenings behind a timelock) and
/// re-derives `deadline_blocks`. Read errors keep the previous budget.
pub struct InboxTracker {
    transport: Arc<dyn InboxTransport>,
    inbox_id: Address,
    store: InboxStore,
    block_time_ms: u64,
    window_package: Option<Address>,
    deadline_blocks: AtomicU64,
}

impl std::fmt::Debug for InboxTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboxTracker")
            .field("inbox_id", &self.inbox_id)
            .field(
                "deadline_blocks",
                &self.deadline_blocks.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl InboxTracker {
    /// Creates a tracker over `inbox_id` with the given persisted marker
    /// store, block time, and chain-package id for window reads. The seeded
    /// `deadline_blocks` applies until the first window read succeeds;
    /// without a package id the seed stands for the tracker's lifetime.
    pub fn new(
        transport: Arc<dyn InboxTransport>,
        inbox_id: Address,
        store: InboxStore,
        deadline_blocks: u64,
        block_time_ms: u64,
        window_package: Option<Address>,
    ) -> Self {
        Self {
            transport,
            inbox_id,
            store,
            block_time_ms,
            window_package,
            deadline_blocks: AtomicU64::new(deadline_blocks),
        }
    }

    /// Polls the inbox for nonces above the local cursor and records each new
    /// one as submitted, before the caller puts it into the L2 pool.
    ///
    /// Returns only freshly tracked submissions. Nonces below the on-chain
    /// settle cursor are skipped (already covered by settlement), and nonces
    /// with no pending entry (pruned between reads) are retried next pass.
    pub async fn sync(&self, at_height: u64) -> Result<Vec<TrackedSubmission>, TrackerError> {
        let contents = self.transport.object_contents(&self.inbox_id).await?;
        let status = parse_inbox_status(&contents)?;
        self.refresh_window().await;
        let tracked = self.store.snapshot()?;

        let deadline_height =
            at_height.saturating_add(self.deadline_blocks.load(Ordering::Relaxed));
        let mut fresh = Vec::new();
        for nonce in status.included_count..status.next_nonce {
            if tracked.contains_key(&nonce) {
                continue;
            }
            let Some(entry) = self
                .transport
                .field_contents(&status.pending_table_uid, nonce)
                .await?
            else {
                // Pruned (covered) between the two reads: nothing to do, and
                // the next pass re-derives the range.
                continue;
            };
            let pending = parse_pending_tx(&entry)?;
            let tx_hash: B256 = keccak256(&pending.tx_bytes);
            self.store.record_submitted(
                nonce,
                deadline_height,
                pending.deadline_ms,
                at_height,
                format!("{tx_hash:#x}"),
                hex::encode(&pending.tx_bytes),
            )?;
            fresh.push(TrackedSubmission {
                nonce,
                tx_hash,
                tx_bytes: pending.tx_bytes,
                carrier_hash: None,
                deadline_ms: pending.deadline_ms,
                deadline_height,
                first_seen_height: at_height,
            });
        }
        Ok(fresh)
    }

    /// Re-derives the block budget from the chain's inclusion window.
    ///
    /// Best effort by design: any read error (transport, clock, decode) keeps
    /// the previous budget with a warning — the settlement gate must never
    /// pause because a window read degraded. A tracker without a package id
    /// never refreshes (the seed stands). A narrowed window shrinks the
    /// budget immediately; an elapsed staged widening grows it without any
    /// transaction, mirroring `inbox::effective_window_ms`.
    async fn refresh_window(&self) {
        let Some(package) = self.window_package else {
            return;
        };
        let now_ms = match self.transport.object_contents(&SUI_CLOCK_ID).await {
            Ok(bytes) => match parse_clock(&bytes) {
                Ok(ms) => ms,
                Err(e) => {
                    warn!(error = %e, "clock decode failed; keeping the previous window budget");
                    return;
                }
            },
            Err(e) => {
                warn!(error = %e, "clock read failed; keeping the previous window budget");
                return;
            }
        };
        let reader = InboxReader::new(Arc::clone(&self.transport), self.inbox_id);
        let view: WindowView = match reader.window(package, now_ms).await {
            Ok(view) => view,
            Err(e) => {
                warn!(error = %e, "window read failed; keeping the previous window budget");
                return;
            }
        };
        let blocks = deadline_blocks_for(view.effective_ms, self.block_time_ms);
        let previous = self.deadline_blocks.swap(blocks, Ordering::Relaxed);
        if previous != blocks {
            info!(
                window_ms = view.effective_ms,
                override_ms = ?view.override_ms,
                pending = ?view.pending.as_ref().map(|p| p.new_window_ms),
                deadline_blocks = blocks,
                "inclusion-window budget updated from chain"
            );
        }
    }

    /// Marks every tracked-but-unincluded nonce whose transaction bytes appear
    /// in the block at `height` as included there.
    ///
    /// Idempotent: replaying the same block re-marks the same height
    /// harmlessly. A matching transaction surfacing at a *different* height
    /// than an existing marker means the same forced transaction landed in two
    /// blocks (a double-include); that errors instead of being recorded.
    ///
    /// Returns the nonces newly marked included by this call.
    pub fn observe_transactions(
        &self,
        height: u64,
        raw_txs: &[Bytes],
    ) -> Result<Vec<u64>, TrackerError> {
        let block_hashes: std::collections::HashSet<B256> =
            raw_txs.iter().map(|tx| keccak256(tx.as_ref())).collect();
        let mut marked = Vec::new();
        for (nonce, record) in self.store.snapshot()? {
            let tx_hash = match &record {
                NonceRecord::Submitted { tx_hash, .. } | NonceRecord::Included { tx_hash, .. } => {
                    tx_hash
                }
            };
            if !block_hashes.contains(&parse_tx_hash(tx_hash)?) {
                continue;
            }
            let newly = matches!(record, NonceRecord::Submitted { .. });
            // Already-included nonces go through the store too: a second
            // height trips the double-include rejection there.
            self.store.mark_included(nonce, height)?;
            if newly {
                marked.push(nonce);
            }
        }
        Ok(marked)
    }

    /// Marks a single nonce included at `height` (crash-recovery path: a
    /// receipt guard found the transaction already mined). Re-marking an
    /// already included nonce is a no-op at the same height.
    pub fn observe_inclusion(&self, nonce: u64, height: u64) -> Result<(), TrackerError> {
        match self.store.get(nonce)? {
            Some(NonceRecord::Included {
                height: existing, ..
            }) if existing == height => Ok(()),
            Some(NonceRecord::Included {
                height: existing, ..
            }) => Err(TrackerError::Store(StoreError::Conflict(format!(
                "inbox nonce {nonce} already included at height {existing}, \
                     refusing second inclusion at height {height}"
            )))),
            Some(NonceRecord::Submitted { .. }) => Ok(self.store.mark_included(nonce, height)?),
            None => Err(TrackerError::Corrupt(format!(
                "cannot mark untracked inbox nonce {nonce} included"
            ))),
        }
    }

    /// Sets or clears the carrier-transaction hash for `nonce` in the
    /// persisted store (see [`InboxStore::record_carrier_hash`]).
    pub fn record_carrier_hash(&self, nonce: u64, hash: Option<B256>) -> Result<(), TrackerError> {
        self.store
            .record_carrier_hash(nonce, hash.map(|h| format!("{h:#x}")))?;
        Ok(())
    }

    /// Returns all submitted-but-unincluded nonces with their transaction
    /// bytes, for (re-)submission to the pool. Included nonces are excluded
    /// by construction, so a post-crash re-pass can never double-include.
    pub fn pending_submissions(&self) -> Result<Vec<TrackedSubmission>, TrackerError> {
        self.store
            .submitted()?
            .into_iter()
            .map(|(nonce, record)| match record {
                NonceRecord::Submitted {
                    deadline_height,
                    deadline_ms,
                    first_seen_height,
                    tx_hash,
                    tx_bytes,
                    carrier_hash,
                } => Ok(TrackedSubmission {
                    nonce,
                    tx_hash: parse_tx_hash(&tx_hash)?,
                    tx_bytes: decode_tx_bytes(&tx_bytes)?,
                    carrier_hash: carrier_hash.map(|h| parse_tx_hash(&h)).transpose()?,
                    deadline_ms,
                    deadline_height,
                    first_seen_height,
                }),
                other => Err(TrackerError::Corrupt(format!(
                    "submitted() returned a {other:?} record for nonce {nonce}"
                ))),
            })
            .collect()
    }

    /// Returns the sequencer's inclusion cursor: the count of tracked nonces
    /// marked included. Passed to `settle` alongside the on-chain cursor
    /// (which never regresses) so covered entries are pruned.
    pub fn settle_cursor(&self) -> Result<u64, TrackerError> {
        Ok(self.store.included_count()?)
    }

    /// Settlement gate: `Halt` when any tracked nonce is past its block
    /// deadline without inclusion, `Clear` otherwise.
    ///
    /// Audits every submitted nonce: deadline heights are not non-decreasing
    /// in nonce order — the block budget is chain-derived and can shrink
    /// between syncs (an operator narrowing applies immediately), so a nonce
    /// tracked later can carry an earlier deadline than one tracked before
    /// it. The reported halt names the most overdue nonce (smallest
    /// deadline height; the lowest nonce wins a tie).
    pub fn halt_check(&self, next_height: u64) -> Result<HaltCheck, TrackerError> {
        Ok(
            match most_overdue_deadline(&self.store.snapshot()?, next_height) {
                Some((nonce, deadline_height)) => HaltCheck::Halt {
                    nonce,
                    deadline_height,
                    next_height,
                },
                None => HaltCheck::Clear,
            },
        )
    }
}

/// The most overdue submitted nonce at `next_height`: smallest deadline
/// height, lowest nonce on a tie. `None` when every pending deadline is
/// still ahead of the settlement height.
fn most_overdue_deadline(
    records: &BTreeMap<u64, NonceRecord>,
    next_height: u64,
) -> Option<(u64, u64)> {
    let mut overdue: Option<(u64, u64)> = None;
    for (nonce, record) in records {
        let NonceRecord::Submitted {
            deadline_height, ..
        } = record
        else {
            continue;
        };
        if *deadline_height >= next_height {
            continue;
        }
        let better = match overdue {
            Some((_, height)) => *deadline_height < height,
            None => true,
        };
        if better {
            overdue = Some((*nonce, *deadline_height));
        }
    }
    overdue
}

/// Parses a stored hex tx hash back into a digest.
fn parse_tx_hash(hex_hash: &str) -> Result<B256, TrackerError> {
    let bytes = decode_tx_bytes(hex_hash)?;
    if bytes.len() != 32 {
        return Err(TrackerError::Corrupt(format!(
            "tx hash must be 32 bytes, got {}: {hex_hash}",
            bytes.len()
        )));
    }
    Ok(B256::from_slice(&bytes))
}

/// Decodes stored hex transaction bytes (tolerates a `0x` prefix).
fn decode_tx_bytes(hex_bytes: &str) -> Result<Vec<u8>, TrackerError> {
    hex::decode(hex_bytes.trim_start_matches("0x"))
        .map_err(|e| TrackerError::Corrupt(format!("invalid hex tx payload: {e}")))
}

/// The active-package pointer follower: reads the Registry's chain-published
/// active package id (`settlement::activate_package`, advanced in the
/// upgrade ceremony's own block) so Move calls repoint without a config edit
/// per node per upgrade. Present only when `sui.follow_package_pointer` is
/// on and the Registry id is configured — the pointer field is
/// package-independent (raw stdlib `vector<u8>` key, stable across
/// upgrades).
pub struct PointerFollow {
    reader: podseq_sui::package_pointer::PackagePointerReader<podseq_sui::inbox::SuiInboxTransport>,
}

impl PointerFollow {
    /// Assembles the follower from config; `None` keeps the configured
    /// package id (follow disabled, or the Registry id missing).
    #[must_use]
    pub fn from_config(sui: &SuiConfig) -> Option<Self> {
        if !sui.follow_package_pointer {
            return None;
        }
        let registry: Address = sui.registry_id.as_deref()?.parse().ok()?;
        // The pointer field is package-independent (raw stdlib key) — the
        // configured settlement_package_id is only the fallback when no
        // pointer is on chain.
        Some(Self {
            reader: podseq_sui::package_pointer::PackagePointerReader::new(
                podseq_sui::inbox::SuiInboxTransport::new(&sui.rpc_url),
                registry,
            ),
        })
    }

    /// The chain-published active package id, `Ok(None)` while the package
    /// has never been upgraded.
    ///
    /// # Errors
    ///
    /// Transport errors from Sui — a follower must never read a partition as
    /// "no pointer".
    pub async fn active_package(
        &self,
    ) -> Result<Option<sui_sdk_types::Address>, podseq_sui::inbox::InboxError> {
        self.reader.active_package().await
    }
}

/// Reads the pointer and repoints the settlement signer when it names a
/// different id. Enablement is config-time (a `None` follower never reads);
/// the same-id no-op lives in [`podseq_sui::Client::set_settlement_package`].
/// A failed read keeps the current package: a Sui partition must not break
/// settling, and the next attempt re-reads.
async fn follow_active_package(
    sui: &podseq_sui::Client,
    follow: Option<&PointerFollow>,
    metrics: &PodseqMetrics,
) {
    let Some(follow) = follow else {
        return;
    };
    let Some(current) = sui.settlement_package().await else {
        return;
    };
    match follow.active_package().await {
        Ok(pointer) => {
            // The pointer only takes effect through the pure decision, so a
            // pointer naming the configured id is a no-op.
            if let Some(id) = podseq_sui::package_pointer::pointer_action(current, pointer, true) {
                if sui.set_settlement_package(id).await {
                    warn!(
                        %id,
                        "active package pointer advanced; Move calls repoint \
                         (set sui.settlement_package_id in config to the same id when convenient)"
                    );
                    metrics.package_pointer_changes_total.inc();
                }
            }
        }
        Err(e) => {
            warn!(
                error = %e,
                "active-package pointer read failed; keeping the configured package"
            );
        }
    }
}

/// Everything the runner needs to drive the inbox integration.
#[derive(Clone)]
pub struct InboxIntegration {
    tracker: Arc<InboxTracker>,
    http: reqwest::Client,
    l2_rpc_url: String,
    /// The operator key for carrier transactions; `None` keeps the
    /// containment behavior for pool-rejected submissions.
    carrier: Option<CarrierSigner>,
    /// The active-package pointer follower; `None` keeps the configured
    /// package id (follow disabled or an id missing).
    pointer_follow: Option<Arc<PointerFollow>>,
}

impl std::fmt::Debug for InboxIntegration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboxIntegration")
            .field("l2_rpc_url", &self.l2_rpc_url)
            .field("carrier", &self.carrier)
            .finish_non_exhaustive()
    }
}

impl InboxIntegration {
    /// Assembles the integration from a tracker and the L2 RPC endpoint used
    /// for pool submission. No carrier key: pool-rejected submissions stay
    /// pending until their deadline (see `submit_pending`).
    pub fn from_parts(tracker: Arc<InboxTracker>, l2_rpc_url: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_default();
        Self {
            tracker,
            http,
            l2_rpc_url,
            carrier: None,
            pointer_follow: None,
        }
    }

    /// Sets the active-package pointer follower.
    #[must_use]
    pub fn with_pointer_follow(mut self, follow: PointerFollow) -> Self {
        self.pointer_follow = Some(Arc::new(follow));
        self
    }

    /// The active-package pointer follower, `None` when follow is disabled
    /// or an id is missing.
    #[must_use]
    pub fn pointer_follow(&self) -> Option<&PointerFollow> {
        self.pointer_follow.as_deref()
    }

    /// Sets the operator key that signs carrier transactions for submissions
    /// the pool rejects raw.
    #[must_use]
    pub fn with_carrier(mut self, carrier: CarrierSigner) -> Self {
        self.carrier = Some(carrier);
        self
    }

    /// Builds the integration from node config. `None` when no inbox is
    /// configured (settlement without force inclusion), leaving the runner's
    /// behavior unchanged.
    pub fn from_config(
        sui: &SuiConfig,
        reth_rpc_url: &str,
        data_dir: &Path,
        block_time_ms: u64,
        carrier: Option<CarrierSigner>,
    ) -> Result<Option<Self>, TrackerError> {
        let Some(inbox_id) = sui.inbox_id.as_deref() else {
            return Ok(None);
        };
        let tracker = build_tracker(sui, inbox_id, data_dir, block_time_ms)?;
        let integration = Self::from_parts(Arc::new(tracker), reth_rpc_url.to_string());
        let integration = match PointerFollow::from_config(sui) {
            Some(follow) => integration.with_pointer_follow(follow),
            None => integration,
        };
        Ok(Some(match carrier {
            Some(carrier) => integration.with_carrier(carrier),
            None => integration,
        }))
    }

    pub fn tracker(&self) -> &Arc<InboxTracker> {
        &self.tracker
    }
}

/// Assembles the tracker from config: both object ids parse fail-closed, and
/// the block budget seeds from the default window until the first chain
/// window read lands.
fn build_tracker(
    sui: &SuiConfig,
    inbox_id: &str,
    data_dir: &Path,
    block_time_ms: u64,
) -> Result<InboxTracker, TrackerError> {
    let inbox_id: Address = inbox_id
        .parse()
        .map_err(|e| TrackerError::Corrupt(format!("parsing sui.inbox_id {inbox_id}: {e}")))?;
    let window_package = sui
        .settlement_package_id
        .as_deref()
        .map(|id| id.parse::<Address>())
        .transpose()
        .map_err(|e| TrackerError::Corrupt(format!("parsing sui.settlement_package_id: {e}")))?;
    let transport = Arc::new(SuiInboxTransport::new(&sui.rpc_url));
    Ok(InboxTracker::new(
        transport,
        inbox_id,
        InboxStore::new(data_dir),
        deadline_blocks_for(INCLUSION_WINDOW_MS, block_time_ms),
        block_time_ms,
        window_package,
    ))
}

/// Spawns the inbox poller when the integration is configured; no-op
/// otherwise. Exits promptly once `shutdown` is set (the interval bounds the
/// exit latency, so no handle needs joining).
pub fn spawn_poller(
    integration: Option<InboxIntegration>,
    metrics: Arc<PodseqMetrics>,
    shutdown: Arc<AtomicBool>,
    interval: Duration,
) {
    if let Some(integration) = integration {
        tokio::spawn(run_poller(integration, metrics, shutdown, interval));
    }
}

/// Poll loop: sync nonces from chain, persist markers, then submit pending
/// transactions to Reth's pool with a crash-replay receipt guard.
async fn run_poller(
    integration: InboxIntegration,
    metrics: Arc<PodseqMetrics>,
    shutdown: Arc<AtomicBool>,
    interval: Duration,
) {
    info!(interval = ?interval, "force-inclusion poller started");
    let mut state = PollState::default();
    while !shutdown.load(Ordering::SeqCst) {
        if let Err(e) = poll_pass(&integration, &metrics, &mut state).await {
            warn!(error = %e, "force-inclusion poll pass failed; retrying next interval");
        }
        tokio::time::sleep(interval).await;
    }
    info!("force-inclusion poller stopped");
}

/// The crash-safe ledger the inclusion core drives: inclusion markers and
/// carrier-hash persistence, both store-backed so a crash re-derives the
/// same state.
pub trait SubmissionLedger: Send + Sync {
    /// Marks `nonce` included at `height`. Idempotent at the same height;
    /// refuses a second inclusion at a different height or an untracked
    /// nonce (local corruption signal — the caller aborts the pass).
    fn observe_inclusion(&self, nonce: u64, height: u64) -> Result<(), TrackerError>;
    /// Sets or clears the carrier hash for `nonce`. `Some` must be recorded
    /// before the carrier enters the pool (persist-before-pool).
    fn record_carrier_hash(&self, nonce: u64, hash: Option<B256>) -> Result<(), TrackerError>;
}

/// The L2 seam the inclusion decision core drives: receipt queries, pool
/// submission, and carrier signing. The production [`HttpSink`] wraps the
/// integration's HTTP client and tracker; the fuzz harness serves a scripted
/// sink so the same decision code runs against adversarial L2 behavior.
pub trait SubmissionSink: Send + Sync {
    /// Receipt height for `hash`; `None` when the chain does not know it.
    fn receipt_height(&self, hash: B256) -> SinkFuture<'_, anyhow::Result<Option<u64>>>;
    /// Whether the pool still knows `hash` (in flight or mined).
    fn tx_known(&self, hash: B256) -> SinkFuture<'_, anyhow::Result<bool>>;
    /// Submits raw bytes to the pool. Takes the bytes by value: the returned
    /// future borrows only `self`.
    fn send_raw(&self, raw: Vec<u8>) -> SinkFuture<'_, Result<String, RawSubmitError>>;
    /// Signs a carrier wrapping `raw` for inbox `nonce`; the hash is what
    /// the receipt guard watches, the envelope is what enters the pool.
    /// Takes the bytes by value: the returned future borrows only `self`.
    fn sign_carrier(
        &self,
        nonce: u64,
        raw: Vec<u8>,
    ) -> SinkFuture<'_, anyhow::Result<(B256, Vec<u8>)>>;
    /// Whether the carrier path is configured (an operator key exists).
    fn carrier_configured(&self) -> bool;
    /// The crash-safe ledger.
    fn ledger(&self) -> &dyn SubmissionLedger;
}

/// Boxed future type for the sink's async operations.
pub type SinkFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// Production [`SubmissionSink`] over the integration's HTTP client and
/// tracker. Thin on purpose: every decision stays in the generic core.
pub struct HttpSink<'a> {
    http: &'a reqwest::Client,
    l2_rpc_url: &'a str,
    carrier: Option<&'a CarrierSigner>,
    tracker: &'a InboxTracker,
}

impl<'a> HttpSink<'a> {
    /// Wraps the integration for one poll pass.
    pub fn new(integration: &'a InboxIntegration) -> Self {
        Self {
            http: &integration.http,
            l2_rpc_url: &integration.l2_rpc_url,
            carrier: integration.carrier.as_ref(),
            tracker: &integration.tracker,
        }
    }
}

impl SubmissionSink for HttpSink<'_> {
    fn receipt_height(&self, hash: B256) -> SinkFuture<'_, anyhow::Result<Option<u64>>> {
        Box::pin(eth_get_transaction_receipt_height(
            self.http,
            self.l2_rpc_url,
            hash,
        ))
    }

    fn tx_known(&self, hash: B256) -> SinkFuture<'_, anyhow::Result<bool>> {
        Box::pin(eth_transaction_in_pool(self.http, self.l2_rpc_url, hash))
    }

    fn send_raw(&self, raw: Vec<u8>) -> SinkFuture<'_, Result<String, RawSubmitError>> {
        let http = self.http.clone();
        let url = self.l2_rpc_url.to_string();
        Box::pin(async move { send_raw_classified(&http, &url, &raw).await })
    }

    fn sign_carrier(
        &self,
        nonce: u64,
        raw: Vec<u8>,
    ) -> SinkFuture<'_, anyhow::Result<(B256, Vec<u8>)>> {
        let Some(carrier) = self.carrier else {
            return Box::pin(std::future::ready(Err(anyhow::anyhow!(
                "no carrier key configured"
            ))));
        };
        let http = self.http.clone();
        let url = self.l2_rpc_url.to_string();
        Box::pin(async move { sign_carrier_tx(&http, &url, carrier, nonce, &raw).await })
    }

    fn carrier_configured(&self) -> bool {
        self.carrier.is_some()
    }

    fn ledger(&self) -> &dyn SubmissionLedger {
        self.tracker
    }
}

impl SubmissionLedger for InboxTracker {
    fn observe_inclusion(&self, nonce: u64, height: u64) -> Result<(), TrackerError> {
        InboxTracker::observe_inclusion(self, nonce, height)
    }

    fn record_carrier_hash(&self, nonce: u64, hash: Option<B256>) -> Result<(), TrackerError> {
        InboxTracker::record_carrier_hash(self, nonce, hash)
    }
}

/// Per-poll-loop bookkeeping for repeat failures: the first failure of a
/// nonce warns; the same failure stays quiet on later passes until the
/// message changes. In-memory only, so a restart warns again rather than
/// silently swallowing a new failure class.
#[derive(Default)]
pub struct PollState {
    warned: std::collections::BTreeMap<u64, String>,
}

impl PollState {
    /// Returns whether this nonce/message pair deserves a warning now.
    fn should_warn(&mut self, nonce: u64, message: &str) -> bool {
        if self.warned.get(&nonce).is_some_and(|prev| prev == message) {
            return false;
        }
        self.warned.insert(nonce, message.to_string());
        true
    }

    /// Drops the failure record once the nonce goes through cleanly.
    fn clear(&mut self, nonce: u64) {
        self.warned.remove(&nonce);
    }
}

/// One pass: sync from chain, then (re-)submit every pending transaction.
///
/// Containment contract: a failure tied to one nonce — pool rejection or
/// transport — never aborts the pass and never starves the nonces after it.
/// A submission the pool refuses deterministically (bytes that do not decode
/// as a signed transaction) can never be included; its deadline then halts
/// the chain by design, enforced independently by the settlement contract
/// and full-node monitors. This pass only keeps the refusal observable and
/// cheap to observe.
async fn poll_pass(
    integration: &InboxIntegration,
    metrics: &PodseqMetrics,
    state: &mut PollState,
) -> anyhow::Result<()> {
    let tracker = integration.tracker();
    let at_height = u64::try_from(metrics.block_height.get().max(0)).unwrap_or(0);

    for submission in tracker.sync(at_height).await? {
        info!(
            nonce = submission.nonce,
            deadline_height = submission.deadline_height,
            hash = %submission.tx_hash,
            "forced transaction tracked from inbox"
        );
    }

    let sink = HttpSink::new(integration);
    for submission in tracker.pending_submissions()? {
        process_submission(&sink, metrics, state, &submission).await?;
    }
    Ok(())
}

/// The receipt guard's verdict for one pending submission.
enum GuardOutcome {
    /// Mined at `height`: sync the inclusion marker.
    Mined(u64),
    /// Still in flight: (re-)submit to the pool.
    Pending,
    /// The guard call itself failed: stay pending, count, warn.
    Failed(anyhow::Error),
}

/// Crash-replay guard (mirrors the bridge relayer): a mined transaction must
/// sync its marker, never be re-sent to the pool.
async fn receipt_guard(sink: &dyn SubmissionSink, tx_hash: B256) -> GuardOutcome {
    match sink.receipt_height(tx_hash).await {
        Ok(Some(height)) => GuardOutcome::Mined(height),
        Ok(None) => GuardOutcome::Pending,
        Err(e) => GuardOutcome::Failed(e),
    }
}

/// The carrier transaction's guard verdict.
enum CarrierGuard {
    /// The carrier mined at `height`: the carried bytes are on-chain record.
    Mined(u64),
    /// Accepted by the pool, awaiting a block: wait, never re-sign (the pool
    /// would answer "already known" to an identical resend).
    InFlight,
    /// The node does not know the hash: the carrier never entered the pool
    /// (crash between persist and submit) or was evicted. Clear the recorded
    /// hash and try again.
    Lost,
    /// The guard call itself failed: stay pending, count, warn.
    Failed(anyhow::Error),
}

async fn carrier_guard(sink: &dyn SubmissionSink, carrier_hash: B256) -> CarrierGuard {
    match sink.receipt_height(carrier_hash).await {
        Ok(Some(height)) => CarrierGuard::Mined(height),
        Ok(None) => match sink.tx_known(carrier_hash).await {
            Ok(true) => CarrierGuard::InFlight,
            Ok(false) => CarrierGuard::Lost,
            Err(e) => CarrierGuard::Failed(e),
        },
        Err(e) => CarrierGuard::Failed(e),
    }
}

/// True while the node still knows `hash` (pool or block); a receipt alone
/// cannot distinguish "waiting for a block" from "never submitted", and
/// waiting forever on the latter forfeits the deadline.
async fn eth_transaction_in_pool(
    http: &reqwest::Client,
    url: &str,
    hash: B256,
) -> anyhow::Result<bool> {
    let response = http
        .post(url)
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_getTransactionByHash",
            "params": [format!("{hash:#x}")],
        }))
        .send()
        .await?
        .json::<serde_json::Value>()
        .await?;
    let result = response
        .get("result")
        .ok_or_else(|| anyhow::anyhow!("transaction response missing result: {response}"))?;
    Ok(!result.is_null())
}

/// One pending submission: guard raw, guard carrier, then submit. A failure
/// tied to this nonce never aborts the pass - see [`poll_pass`].
pub async fn process_submission<S: SubmissionSink>(
    sink: &S,
    metrics: &PodseqMetrics,
    state: &mut PollState,
    submission: &TrackedSubmission,
) -> anyhow::Result<()> {
    let nonce = submission.nonce;
    match receipt_guard(sink, submission.tx_hash).await {
        GuardOutcome::Mined(height) => {
            sink.ledger().observe_inclusion(nonce, height)?;
            info!(
                nonce,
                height, "forced transaction already mined; inclusion marker synced"
            );
            state.clear(nonce);
            return Ok(());
        }
        GuardOutcome::Failed(e) => {
            record_failure(
                metrics,
                state,
                nonce,
                &e.to_string(),
                "receipt guard failed; nonce stays pending",
            );
            return Ok(());
        }
        GuardOutcome::Pending => {}
    }

    if let Some(carrier_hash) = submission.carrier_hash {
        match carrier_guard(sink, carrier_hash).await {
            CarrierGuard::Mined(height) => {
                sink.ledger().observe_inclusion(nonce, height)?;
                info!(
                    nonce,
                    height, "carrier transaction mined; carried bytes are on-chain record"
                );
                state.clear(nonce);
                return Ok(());
            }
            CarrierGuard::InFlight => {
                debug!(
                    nonce,
                    hash = %carrier_hash,
                    "carrier transaction still in flight"
                );
                return Ok(());
            }
            CarrierGuard::Lost => {
                sink.ledger().record_carrier_hash(nonce, None)?;
            }
            CarrierGuard::Failed(e) => {
                record_failure(
                    metrics,
                    state,
                    nonce,
                    &e.to_string(),
                    "carrier guard failed; nonce stays pending",
                );
                return Ok(());
            }
        }
    }

    submit_pending(sink, metrics, state, submission).await;
    Ok(())
}

/// (Re-)submits the raw bytes to Reth's pool; on a pool rejection, carries
/// the submission instead.
async fn submit_pending<S: SubmissionSink>(
    sink: &S,
    metrics: &PodseqMetrics,
    state: &mut PollState,
    submission: &TrackedSubmission,
) {
    match sink.send_raw(submission.tx_bytes.clone()).await {
        Ok(hash) => {
            debug!(
                nonce = submission.nonce,
                hash = %hash,
                "forced transaction submitted to the L2 pool"
            );
            state.clear(submission.nonce);
        }
        Err(RawSubmitError::Rejected { message }) => {
            let message = format!("pool rejected the submission: {message}");
            if sink.carrier_configured() {
                // The rejection is the expected first act of the carrier
                // path; the carrier's own outcome is what gets counted.
                warn_once(
                    state,
                    submission.nonce,
                    &message,
                    "forced transaction not accepted by the pool",
                );
                submit_carrier(sink, metrics, state, submission).await;
            } else {
                record_failure(
                    metrics,
                    state,
                    submission.nonce,
                    &message,
                    "forced transaction not accepted by the pool; \
                     the entry stays pending until its deadline",
                );
            }
        }
        Err(e @ RawSubmitError::Transport(_)) => record_failure(
            metrics,
            state,
            submission.nonce,
            &e.to_string(),
            "forced transaction not accepted by the pool; \
             the entry stays pending until its deadline",
        ),
    }
}

/// Signs and submits the carrier transaction embedding the submission the
/// pool refused. Without a carrier key configured this is a no-op: the entry
/// stays pending and its deadline halts the chain, the honest outcome for
/// bytes the chain refuses to carry.
async fn submit_carrier<S: SubmissionSink>(
    sink: &S,
    metrics: &PodseqMetrics,
    state: &mut PollState,
    submission: &TrackedSubmission,
) {
    if !sink.carrier_configured() {
        return;
    }
    let nonce = submission.nonce;
    let (tx_hash, raw) = match sink.sign_carrier(nonce, submission.tx_bytes.clone()).await {
        Ok(pair) => pair,
        Err(e) => {
            record_failure(
                metrics,
                state,
                nonce,
                &e.to_string(),
                "carrier transaction could not be signed; \
                     the entry stays pending until its deadline",
            );
            return;
        }
    };
    // Persist BEFORE the pool: a crash after acceptance still knows which
    // receipt to watch.
    if let Err(e) = sink.ledger().record_carrier_hash(nonce, Some(tx_hash)) {
        record_failure(
            metrics,
            state,
            nonce,
            &e.to_string(),
            "carrier hash not persisted; nonce stays pending",
        );
        return;
    }
    match sink.send_raw(raw).await {
        Ok(_) => {
            debug!(
                nonce,
                hash = %tx_hash,
                "carrier transaction submitted; the carried bytes become \
                 on-chain record when it mines"
            );
            metrics.inbox_carriers_total.inc();
            state.clear(nonce);
        }
        Err(e) => record_failure(
            metrics,
            state,
            nonce,
            &e.to_string(),
            "carrier transaction not accepted by the pool; \
             the entry stays pending until its deadline",
        ),
    }
}

/// Counts the failure and warns unless this nonce already warned with the
/// same message.
fn record_failure(
    metrics: &PodseqMetrics,
    state: &mut PollState,
    nonce: u64,
    message: &str,
    context: &'static str,
) {
    metrics.inbox_submit_failures_total.inc();
    if state.should_warn(nonce, message) {
        warn!(nonce, error = %message, "{context}");
    }
}

/// Warns once per distinct message without counting a failure: the raw
/// rejection is the expected first act of the carrier path, not a lost race.
fn warn_once(state: &mut PollState, nonce: u64, message: &str, context: &'static str) {
    if state.should_warn(nonce, message) {
        warn!(nonce, error = %message, "{context}");
    }
}

/// Queries Reth for a transaction receipt; `Ok(Some(height))` when mined.
async fn eth_get_transaction_receipt_height(
    http: &reqwest::Client,
    url: &str,
    hash: B256,
) -> anyhow::Result<Option<u64>> {
    let response = http
        .post(url)
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_getTransactionReceipt",
            "params": [format!("{hash:#x}")],
        }))
        .send()
        .await?
        .json::<serde_json::Value>()
        .await?;
    let result = response
        .get("result")
        .ok_or_else(|| anyhow::anyhow!("receipt response missing result: {response}"))?;
    if result.is_null() {
        return Ok(None);
    }
    let number = result
        .get("blockNumber")
        .and_then(|v| v.as_str())
        .context("receipt missing blockNumber")?;
    Ok(Some(
        u64::from_str_radix(number.trim_start_matches("0x"), 16)
            .context("receipt blockNumber is not hex")?,
    ))
}

/// Settlement-side gate wait: refuses (returns `false` on shutdown, spins
/// otherwise) while the tracker reports an expired nonce for `height`.
///
/// A gate read error fails open: the settlement contract re-checks the
/// deadline on chain inside `settle`, so the sequencer-side gate is an early
/// refusal, not the enforcement point.
pub async fn wait_inclusion_gate(
    inbox: Option<&InboxIntegration>,
    height: u64,
    shutting_down: &Arc<AtomicBool>,
    backoff: Duration,
) -> bool {
    let Some(inbox) = inbox else {
        return true;
    };
    loop {
        if shutting_down.load(Ordering::SeqCst) {
            return false;
        }
        match inbox.tracker().halt_check(height) {
            Ok(HaltCheck::Clear) => return true,
            Ok(HaltCheck::Halt {
                nonce,
                deadline_height,
                ..
            }) => {
                warn!(
                    height,
                    nonce,
                    deadline_height,
                    "settlement paused: force-inclusion deadline exceeded without inclusion"
                );
                tokio::time::sleep(backoff).await;
            }
            Err(e) => {
                warn!(
                    error = %e,
                    "force-inclusion gate unreadable; settling (contract re-checks the deadline)"
                );
                return true;
            }
        }
    }
}

/// Commits a block, passing the sequencer's inclusion cursor when the inbox
/// integration is configured; falls back to the plain on-chain cursor read
/// otherwise (and when the local cursor is unreadable). Thin dispatcher so
/// the settle path adds no branching.
pub async fn commit_with_inbox(
    sui: &podseq_sui::Client,
    inbox: Option<&InboxIntegration>,
    block: &podseq_core::Block,
    blob_id: &podseq_core::BlobId,
) -> Result<(), SettlementError> {
    let Some(inbox) = inbox else {
        return sui.commit_typed(block, blob_id).await;
    };
    match inbox.tracker().settle_cursor() {
        Ok(cursor) => sui.commit_with_cursor_typed(block, blob_id, cursor).await,
        Err(e) => {
            warn!(
                error = %e,
                "inclusion cursor unreadable; settling with the on-chain cursor"
            );
            sui.commit_typed(block, blob_id).await
        }
    }
}

/// Settles one block under the force-inclusion gate: refuses while a tracked
/// nonce is past its block deadline (stalling with backoff — the pause ends
/// the moment the overdue transaction is included), then commits with the
/// sequencer's inclusion cursor. Returns `false` only when shutdown
/// interrupted the wait or the commit.
pub async fn settle_with_gate(
    sui: &podseq_sui::Client,
    inbox: Option<&InboxIntegration>,
    block: &podseq_core::Block,
    blob_id: &podseq_core::BlobId,
    shutting_down: &Arc<AtomicBool>,
    metrics: &PodseqMetrics,
) -> bool {
    let height = block.header.height;
    if !wait_inclusion_gate(inbox, height, shutting_down, Duration::from_millis(500)).await {
        return false;
    }
    let committed = settle_retry_loop(
        shutting_down,
        Duration::from_millis(500),
        Duration::from_secs(10),
        metrics,
        || wait_inclusion_gate(inbox, height, shutting_down, Duration::from_millis(500)),
        || async {
            let started = std::time::Instant::now();
            // The chain-published active-package pointer re-read per attempt:
            // an upgraded package is live for the very next settle, and a
            // failed read keeps the current package (never pauses settling).
            follow_active_package(
                sui,
                inbox.and_then(InboxIntegration::pointer_follow),
                metrics,
            )
            .await;
            let result = commit_with_inbox(sui, inbox, block, blob_id).await;
            if result.is_ok() {
                metrics
                    .settlement_duration
                    .observe(started.elapsed().as_secs_f64());
                metrics.settlement_height.set(height as i64);
            }
            result
        },
        tokio::time::sleep,
    )
    .await;
    match committed {
        Some(()) => {
            info!(height, "block committed on Sui");
            true
        }
        None => false,
    }
}

/// How a settled settle attempt should be handled by the retry loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SettleOutcome {
    /// The block is committed on Sui.
    Committed,
    /// A transient failure (RPC, key, unknown error): back off and retry.
    Retry,
    /// The contract refused with the inbox deadline exceeded — the local gate
    /// view disagreed with the chain. Re-check the inclusion gate before the
    /// next attempt: once the overdue transaction is included, the gate
    /// reopens and the retry succeeds.
    RecheckGate,
    /// The contract refused with an attributable equivocation (conflicting
    /// blob or state root for this height). Resubmitting identical bytes can
    /// never succeed and every abort burns real gas: stop, leave the pending
    /// marker for restart recovery, and let the full-node gates page.
    Halt,
}

fn settle_outcome(result: &Result<(), SettlementError>) -> SettleOutcome {
    match result {
        Ok(()) => SettleOutcome::Committed,
        Err(e) => match e.abort_class() {
            Some(podseq_sui::AbortClass::Equivocation) => SettleOutcome::Halt,
            Some(podseq_sui::AbortClass::DeadlineExceeded) => SettleOutcome::RecheckGate,
            Some(podseq_sui::AbortClass::AuthorityRotated)
            | Some(podseq_sui::AbortClass::Other) => SettleOutcome::Retry,
            None => SettleOutcome::Retry,
        },
    }
}

/// Retries settlement until it succeeds, the abort class says stop, or
/// shutdown. Unlike the generic backoff helper this loop sees typed errors:
/// an equivocation abort stops the loop loudly (one gas burn, not an infinite
/// one), a deadline abort re-checks the inclusion gate first, and everything
/// else keeps the plain backoff. The inter-attempt sleep is injectable
/// (`sleep_between`; production passes `tokio::time::sleep`) so the routing
/// core is harness-driveable without a timer. Returns `Some(())` when
/// committed, `None` otherwise (the pending marker stays intact so the block
/// is re-settled on restart).
pub async fn settle_retry_loop<A, FutA, G, FutG, S, FutS>(
    shutting_down: &Arc<AtomicBool>,
    initial: Duration,
    max_backoff: Duration,
    metrics: &PodseqMetrics,
    gate: G,
    mut attempt: A,
    sleep_between: S,
) -> Option<()>
where
    A: FnMut() -> FutA,
    FutA: std::future::Future<Output = Result<(), SettlementError>>,
    G: Fn() -> FutG,
    FutG: std::future::Future<Output = bool>,
    S: Fn(Duration) -> FutS,
    FutS: std::future::Future<Output = ()>,
{
    let mut backoff = initial;
    loop {
        if shutting_down.load(Ordering::SeqCst) {
            return None;
        }
        let result = attempt().await;
        match settle_outcome(&result) {
            SettleOutcome::Committed => return Some(()),
            SettleOutcome::Halt => {
                metrics.settlement_abort.inc();
                if let Err(e) = result {
                    error!(
                        error = %e,
                        "settlement refused with an attributable equivocation; \
                         leaving the pending marker for restart recovery and \
                         stopping settlement retries"
                    );
                }
                return None;
            }
            SettleOutcome::RecheckGate => {
                metrics.settlement_abort.inc();
                if let Err(e) = &result {
                    warn!(
                        error = %e,
                        "settlement refused with the inbox deadline exceeded; \
                         re-checking the inclusion gate before the next attempt"
                    );
                }
                if !gate().await {
                    return None;
                }
            }
            SettleOutcome::Retry => {
                if let Err(e) = &result {
                    warn!(error = %e, "settle failed; retrying in {backoff:?}");
                }
            }
        }
        sleep_between(backoff).await;
        backoff = (backoff * 2).min(max_backoff);
    }
}

/// Marks inclusions for a freshly built block. Standalone helper so
/// `produce_block` gains no branches.
pub fn observe_block_inclusions(inbox: Option<&InboxIntegration>, raw_txs: &[Bytes], height: u64) {
    let Some(inbox) = inbox else {
        return;
    };
    match inbox.tracker().observe_transactions(height, raw_txs) {
        Ok(marked) if !marked.is_empty() => {
            info!(height, nonces = ?marked, "forced transactions included in block");
        }
        Ok(_) => {}
        Err(e) => {
            warn!(height, error = %e, "failed to record forced-tx inclusions");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::InboxStore;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::AtomicU32;

    /// The retry loop classifies each settle attempt: equivocation must stop
    /// the loop (resubmitting identical bytes can never succeed and every
    /// abort burns gas), a deadline abort must re-check the inclusion gate
    /// (the local view disagreed with the chain; inclusion reopens it), and
    /// everything else keeps the backoff retry.
    #[test]
    fn settle_outcome_routes_each_error_class() {
        let deadline = SettlementError::MoveAbort {
            label: "settle".into(),
            module: "inbox".into(),
            code: podseq_sui::ABORT_CODE_DEADLINE_EXCEEDED,
        };
        let equivocation = SettlementError::MoveAbort {
            label: "settle".into(),
            module: "settlement".into(),
            code: podseq_sui::ABORT_CODE_CONFLICTING_BLOB,
        };
        let rotated = SettlementError::MoveAbort {
            label: "settle".into(),
            module: "settlement".into(),
            code: podseq_sui::ABORT_CODE_ROTATED,
        };
        let unknown_abort = SettlementError::MoveAbort {
            label: "settle".into(),
            module: "settlement".into(),
            code: 9,
        };
        let opaque = SettlementError::Execution("rpc hiccup".into());

        assert_eq!(settle_outcome(&Ok(())), SettleOutcome::Committed);
        assert_eq!(settle_outcome(&Err(deadline)), SettleOutcome::RecheckGate);
        assert_eq!(settle_outcome(&Err(equivocation)), SettleOutcome::Halt);
        assert_eq!(settle_outcome(&Err(rotated)), SettleOutcome::Retry);
        assert_eq!(settle_outcome(&Err(unknown_abort)), SettleOutcome::Retry);
        assert_eq!(settle_outcome(&Err(opaque)), SettleOutcome::Retry);
    }

    fn halt_error() -> SettlementError {
        SettlementError::MoveAbort {
            label: "settle".into(),
            module: "settlement".into(),
            code: podseq_sui::ABORT_CODE_CONFLICTING_BLOB,
        }
    }

    fn deadline_error() -> SettlementError {
        SettlementError::MoveAbort {
            label: "settle".into(),
            module: "inbox".into(),
            code: podseq_sui::ABORT_CODE_DEADLINE_EXCEEDED,
        }
    }

    #[tokio::test]
    async fn settle_retry_loop_stops_on_equivocation_after_one_attempt() {
        let shutting_down = Arc::new(AtomicBool::new(false));
        let metrics = PodseqMetrics::new();
        let attempts = Arc::new(AtomicU32::new(0));
        let attempts_clone = Arc::clone(&attempts);

        let settled = settle_retry_loop(
            &shutting_down,
            Duration::ZERO,
            Duration::ZERO,
            &metrics,
            || async { true },
            || {
                let attempts = Arc::clone(&attempts_clone);
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    Err(halt_error())
                }
            },
            tokio::time::sleep,
        )
        .await;

        assert_eq!(
            settled, None,
            "equivocation must not report the block settled"
        );
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "no re-submit after an attributable equivocation"
        );
        let mut buffer = String::new();
        prometheus_client::encoding::text::encode(&mut buffer, &metrics.registry).unwrap();
        assert!(buffer.contains("podseq_settlement_abort_total 1"));
    }

    #[tokio::test]
    async fn settle_retry_loop_regates_on_a_deadline_abort() {
        let shutting_down = Arc::new(AtomicBool::new(false));
        let metrics = PodseqMetrics::new();
        let attempts = Arc::new(AtomicU32::new(0));
        let attempts_clone = Arc::clone(&attempts);
        let gates = Arc::new(AtomicU32::new(0));
        let gates_clone = Arc::clone(&gates);

        let settled = settle_retry_loop(
            &shutting_down,
            Duration::ZERO,
            Duration::ZERO,
            &metrics,
            || {
                let gates = Arc::clone(&gates_clone);
                async move {
                    gates.fetch_add(1, Ordering::SeqCst);
                    true
                }
            },
            || {
                let attempts = Arc::clone(&attempts_clone);
                async move {
                    let n = attempts.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        Err(deadline_error())
                    } else {
                        Ok(())
                    }
                }
            },
            tokio::time::sleep,
        )
        .await;

        assert_eq!(settled, Some(()));
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(
            gates.load(Ordering::SeqCst),
            1,
            "a deadline abort means the local inbox view disagreed with the chain: the loop re-checks the gate before resubmitting (the initial gate ran outside the loop)"
        );
    }

    #[tokio::test]
    async fn settle_retry_loop_keeps_the_backoff_on_transient_errors() {
        let shutting_down = Arc::new(AtomicBool::new(false));
        let metrics = PodseqMetrics::new();
        let attempts = Arc::new(AtomicU32::new(0));
        let attempts_clone = Arc::clone(&attempts);
        let gates = Arc::new(AtomicU32::new(0));
        let gates_clone = Arc::clone(&gates);

        let settled = settle_retry_loop(
            &shutting_down,
            Duration::ZERO,
            Duration::ZERO,
            &metrics,
            || {
                let gates = Arc::clone(&gates_clone);
                async move {
                    gates.fetch_add(1, Ordering::SeqCst);
                    true
                }
            },
            || {
                let attempts = Arc::clone(&attempts_clone);
                async move {
                    let n = attempts.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        Err(SettlementError::Execution("rpc hiccup".into()))
                    } else {
                        Ok(())
                    }
                }
            },
            tokio::time::sleep,
        )
        .await;

        assert_eq!(settled, Some(()));
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(
            gates.load(Ordering::SeqCst),
            0,
            "a non-abort failure is not an inbox disagreement: no in-loop gate read (the initial gate ran outside the loop)"
        );
    }

    #[tokio::test]
    async fn settle_retry_loop_honors_shutdown_between_attempts() {
        let shutting_down = Arc::new(AtomicBool::new(false));
        let metrics = PodseqMetrics::new();
        let attempts = Arc::new(AtomicU32::new(0));
        let attempts_clone = Arc::clone(&attempts);
        let shutdown_handle = Arc::clone(&shutting_down);

        let settled = settle_retry_loop(
            &shutting_down,
            Duration::ZERO,
            Duration::ZERO,
            &metrics,
            || async { true },
            move || {
                let shutdown_handle = Arc::clone(&shutdown_handle);
                let attempts = Arc::clone(&attempts_clone);
                async move {
                    let n = attempts.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        Err(SettlementError::Execution("rpc hiccup".into()))
                    } else {
                        shutdown_handle.store(true, Ordering::SeqCst);
                        Err(SettlementError::Execution("rpc hiccup".into()))
                    }
                }
            },
            tokio::time::sleep,
        )
        .await;

        assert_eq!(settled, None);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn settle_retry_loop_stops_when_the_regate_fails() {
        let shutting_down = Arc::new(AtomicBool::new(false));
        let metrics = PodseqMetrics::new();
        let attempts = Arc::new(AtomicU32::new(0));
        let attempts_clone = Arc::clone(&attempts);

        let settled = settle_retry_loop(
            &shutting_down,
            Duration::ZERO,
            Duration::ZERO,
            &metrics,
            || async { false },
            || {
                let attempts = Arc::clone(&attempts_clone);
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    Err(deadline_error())
                }
            },
            tokio::time::sleep,
        )
        .await;

        assert_eq!(
            settled, None,
            "the gate re-check failing means the chain is past the deadline again: stop and leave the pending marker"
        );
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "no resubmission past a failed gate"
        );
    }

    #[tokio::test]
    async fn settle_retry_loop_stops_when_shutdown_is_set_before_the_first_attempt() {
        let shutting_down = Arc::new(AtomicBool::new(true));
        let metrics = PodseqMetrics::new();
        let attempts = Arc::new(AtomicU32::new(0));
        let attempts_clone = Arc::clone(&attempts);

        let settled = settle_retry_loop(
            &shutting_down,
            Duration::ZERO,
            Duration::ZERO,
            &metrics,
            || async { true },
            || {
                let attempts = Arc::clone(&attempts_clone);
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    Err(SettlementError::Execution("rpc hiccup".into()))
                }
            },
            tokio::time::sleep,
        )
        .await;

        assert_eq!(settled, None);
        assert_eq!(attempts.load(Ordering::SeqCst), 0);
    }

    /// The sleep is injectable so the routing core is harness-driveable; the
    /// recorded durations pin the backoff arithmetic itself: it doubles from
    /// `initial` and caps at `max_backoff`, and the attempt that commits
    /// consumes no sleep (there is nothing to wait between).
    #[tokio::test]
    async fn settle_retry_loop_records_the_backoff_sequence() {
        let shutting_down = Arc::new(AtomicBool::new(false));
        let metrics = PodseqMetrics::new();
        let attempts = Arc::new(AtomicU32::new(0));
        let attempts_clone = Arc::clone(&attempts);
        let sleeps = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sleeps_handle = Arc::clone(&sleeps);

        let settled = settle_retry_loop(
            &shutting_down,
            Duration::from_millis(1),
            Duration::from_millis(5),
            &metrics,
            || async { true },
            || {
                let attempts = Arc::clone(&attempts_clone);
                async move {
                    let n = attempts.fetch_add(1, Ordering::SeqCst);
                    if n < 5 {
                        Err(SettlementError::Execution("rpc hiccup".into()))
                    } else {
                        Ok(())
                    }
                }
            },
            |d: Duration| {
                let sleeps = Arc::clone(&sleeps_handle);
                async move {
                    sleeps.lock().unwrap().push(d);
                }
            },
        )
        .await;

        assert_eq!(settled, Some(()));
        assert_eq!(attempts.load(Ordering::SeqCst), 6);
        let recorded = sleeps.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec![
                Duration::from_millis(1),
                Duration::from_millis(2),
                Duration::from_millis(4),
                Duration::from_millis(5),
                Duration::from_millis(5),
            ],
            "backoff doubles and caps at max_backoff; the committing attempt records no sleep"
        );
    }

    const INBOX_ID: [u8; 32] = [0x11; 32];
    const TABLE_UID: [u8; 32] = [0x22; 32];

    /// BCS mirror of `Inbox` (see `move/sources/inbox.move`).
    #[derive(serde::Serialize)]
    #[allow(dead_code)]
    struct InboxMirror {
        id: Address,
        next_nonce: u64,
        included_count: u64,
        last_settled_ts: u64,
        pending: TableMirror,
    }
    #[derive(serde::Serialize)]
    #[allow(dead_code)]
    struct TableMirror {
        id: Address,
        size: u64,
    }
    /// BCS mirror of `sui::dynamic_field::Field<u64, inbox::PendingTx>`.
    #[derive(serde::Serialize)]
    #[allow(dead_code)]
    struct FieldMirror {
        id: Address,
        name: u64,
        value: PendingTxMirror,
    }
    #[derive(serde::Serialize)]
    #[allow(dead_code)]
    struct PendingTxMirror {
        deadline_ms: u64,
        tx_bytes: Vec<u8>,
    }

    fn inbox_bcs(next_nonce: u64, included_count: u64) -> Vec<u8> {
        let inbox = InboxMirror {
            id: Address::new([0; 32]),
            next_nonce,
            included_count,
            last_settled_ts: 1_000,
            pending: TableMirror {
                id: Address::new(TABLE_UID),
                size: next_nonce - included_count,
            },
        };
        bcs::to_bytes(&inbox).unwrap()
    }

    fn field_bcs(nonce: u64, deadline_ms: u64, tx_bytes: &[u8]) -> Vec<u8> {
        let field = FieldMirror {
            id: Address::new([0xbb; 32]),
            name: nonce,
            value: PendingTxMirror {
                deadline_ms,
                tx_bytes: tx_bytes.to_vec(),
            },
        };
        bcs::to_bytes(&field).unwrap()
    }

    /// Mock at the `get_object` transport boundary, same shape as the sui-crate
    /// mock: two maps, one per read shape. Ids in `fail_ids` error instead of
    /// serving contents, to exercise degraded window reads.
    #[derive(Default)]
    struct MockTransport {
        objects: BTreeMap<Address, Vec<u8>>,
        fields: BTreeMap<(Address, u64), Vec<u8>>,
        fail_ids: BTreeSet<Address>,
    }

    impl MockTransport {
        fn with_inbox(next_nonce: u64, included_count: u64, pending: &[(u64, &[u8])]) -> Self {
            let mut t = Self::default();
            t.objects.insert(
                Address::new(INBOX_ID),
                inbox_bcs(next_nonce, included_count),
            );
            let table = Address::new(TABLE_UID);
            for (nonce, tx) in pending {
                t.fields
                    .insert((table, *nonce), field_bcs(*nonce, 1_600_000 + nonce, tx));
            }
            t
        }
    }

    impl InboxTransport for MockTransport {
        fn object_contents<'a>(
            &'a self,
            id: &'a Address,
        ) -> podseq_sui::inbox::InboxFuture<'a, Result<Vec<u8>, podseq_sui::inbox::InboxError>>
        {
            Box::pin(async move {
                if self.fail_ids.contains(id) {
                    return Err(podseq_sui::inbox::InboxError::Rpc(format!(
                        "read down: {id}"
                    )));
                }
                self.objects.get(id).cloned().ok_or_else(|| {
                    podseq_sui::inbox::InboxError::NotFound(format!("no object {id}"))
                })
            })
        }

        fn field_contents<'a>(
            &'a self,
            table: &'a Address,
            key: u64,
        ) -> podseq_sui::inbox::InboxFuture<
            'a,
            Result<Option<Vec<u8>>, podseq_sui::inbox::InboxError>,
        > {
            Box::pin(async move { Ok(self.fields.get(&(*table, key)).cloned()) })
        }
    }

    fn tmp_dir() -> std::path::PathBuf {
        // Process id + counter instead of a clock: tests run in parallel in
        // one process, and same-nanosecond collisions would share a data dir.
        use std::sync::atomic::{AtomicU64, Ordering};
        static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "podseq-inbox-tracker-test-{}-{}",
            std::process::id(),
            DIR_COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct TestRig {
        tracker: InboxTracker,
        dir: std::path::PathBuf,
    }

    fn rig(
        next_nonce: u64,
        included_count: u64,
        pending: &[(u64, &[u8])],
        deadline_blocks: u64,
    ) -> TestRig {
        let dir = tmp_dir();
        let transport = Arc::new(MockTransport::with_inbox(
            next_nonce,
            included_count,
            pending,
        ));
        let tracker = InboxTracker::new(
            Arc::clone(&transport) as Arc<dyn InboxTransport>,
            Address::new(INBOX_ID),
            InboxStore::new(&dir),
            deadline_blocks,
            1_000,
            None,
        );
        TestRig { tracker, dir }
    }

    impl Drop for TestRig {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.dir).ok();
        }
    }

    fn bytes_of(b: &[u8]) -> Bytes {
        Bytes::from(b.to_vec())
    }

    #[tokio::test]
    async fn sync_reads_next_nonce_and_records_submissions_before_pool() {
        let r = rig(2, 0, &[(0, b"tx-a"), (1, b"tx-b")], 3);

        let fresh = r.tracker.sync(10).await.unwrap();
        assert_eq!(fresh.len(), 2);
        assert_eq!(fresh[0].nonce, 0);
        assert_eq!(fresh[0].tx_bytes, b"tx-a".to_vec());
        assert_eq!(fresh[0].tx_hash, keccak256(b"tx-a"));
        // Deadline anchored at the observation height plus the block budget.
        assert_eq!(fresh[0].deadline_height, 13);
        assert_eq!(fresh[0].deadline_ms, 1_600_000);
        assert_eq!(fresh[1].nonce, 1);
        assert_eq!(fresh[1].deadline_height, 13);

        // Markers persisted before the caller submits to the pool.
        assert!(matches!(r.tracker.pending_submissions().unwrap().len(), 2));
    }

    #[tokio::test]
    async fn sync_skips_nonces_below_the_onchain_cursor() {
        let r = rig(3, 2, &[(0, b"tx-a"), (1, b"tx-b"), (2, b"tx-c")], 3);

        let fresh = r.tracker.sync(5).await.unwrap();
        // Nonces 0 and 1 are already covered by the on-chain settle cursor:
        // only nonce 2 is sequencer business.
        assert_eq!(fresh.iter().map(|s| s.nonce).collect::<Vec<_>>(), vec![2]);
    }

    #[tokio::test]
    async fn sync_tolerates_entries_missing_between_reads() {
        // Nonce 1 was pruned (covered) between the inbox read and the field
        // read: skip it, track the rest, never error.
        let r = rig(2, 0, &[(0, b"tx-a")], 3);
        // (nonce 1 has no entry in the mock's field map)

        let fresh = r.tracker.sync(4).await.unwrap();
        assert_eq!(fresh.iter().map(|s| s.nonce).collect::<Vec<_>>(), vec![0]);
        assert!(!r.tracker.pending_submissions().unwrap().is_empty());
    }

    #[tokio::test]
    async fn sync_is_idempotent_across_passes() {
        let r = rig(1, 0, &[(0, b"tx-a")], 3);

        let first = r.tracker.sync(1).await.unwrap();
        assert_eq!(first.len(), 1);
        let second = r.tracker.sync(2).await.unwrap();
        assert!(second.is_empty());
        assert_eq!(r.tracker.pending_submissions().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn observe_transactions_marks_the_block_that_contains_the_tx() {
        let r = rig(2, 0, &[(0, b"tx-a"), (1, b"tx-b")], 3);
        r.tracker.sync(10).await.unwrap();

        let block_txs = vec![bytes_of(b"unrelated"), bytes_of(b"tx-a")];
        let marked = r.tracker.observe_transactions(11, &block_txs).unwrap();
        assert_eq!(marked, vec![0]);
        assert_eq!(
            r.tracker.observe_transactions(11, &block_txs).unwrap(),
            Vec::<u64>::new(),
            "replaying the same block must not re-mark"
        );
    }

    #[tokio::test]
    async fn observe_transactions_rejects_double_inclusion_at_different_height() {
        let r = rig(1, 0, &[(0, b"tx-a")], 3);
        r.tracker.sync(10).await.unwrap();

        let block_txs = vec![bytes_of(b"tx-a")];
        r.tracker.observe_transactions(11, &block_txs).unwrap();
        // The same forced transaction appearing again at height 12 means it
        // landed in two blocks: refuse to record it.
        assert!(r.tracker.observe_transactions(12, &block_txs).is_err());
    }

    #[tokio::test]
    async fn pending_submissions_excludes_included_after_reload() {
        // Crash simulation: sync, include nonce 0, then rebuild the tracker
        // from the same data dir. The re-submission set must not contain the
        // included nonce, so a crash-recovery re-pass cannot double-include.
        let dir = tmp_dir();
        let transport = Arc::new(MockTransport::with_inbox(
            2,
            0,
            &[(0, b"tx-a"), (1, b"tx-b")],
        ));
        let store = InboxStore::new(&dir);
        {
            let tracker = InboxTracker::new(
                Arc::clone(&transport) as Arc<dyn InboxTransport>,
                Address::new(INBOX_ID),
                store,
                3,
                1_000,
                None,
            );
            tracker.sync(10).await.unwrap();
            tracker
                .observe_transactions(11, &[bytes_of(b"tx-a")])
                .unwrap();
        }
        let recovered = InboxTracker::new(
            Arc::clone(&transport) as Arc<dyn InboxTransport>,
            Address::new(INBOX_ID),
            InboxStore::new(&dir),
            3,
            1_000,
            None,
        );
        let pending: Vec<u64> = recovered
            .pending_submissions()
            .unwrap()
            .into_iter()
            .map(|s| s.nonce)
            .collect();
        assert_eq!(pending, vec![1]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn crash_between_mark_included_and_settle_preserves_cursor_and_gate() {
        // The K2 crash window: produce_block marked nonce 0 included at
        // height 11 (persist-before-settle), then the process died before the
        // settle call landed. Recovery rebuilds the tracker from the same
        // data dir and must (a) not lose the inclusion — the settle cursor
        // still counts it, so the re-settled block covers the nonce on chain,
        // (b) not double-include — the marked nonce never re-enters the pool
        // submission set, and (c) leave the settlement gate clear, so the
        // recovery path proceeds instead of halting on its own marker.
        let dir = tmp_dir();
        let transport = Arc::new(MockTransport::with_inbox(
            2,
            0,
            &[(0, b"tx-a"), (1, b"tx-b")],
        ));
        {
            let tracker = InboxTracker::new(
                Arc::clone(&transport) as Arc<dyn InboxTransport>,
                Address::new(INBOX_ID),
                InboxStore::new(&dir),
                3,
                1_000,
                None,
            );
            tracker.sync(10).await.unwrap();
            tracker
                .observe_transactions(11, &[bytes_of(b"tx-a")])
                .unwrap();
            // (crash: the settle call for height 11 never ran)
        }
        let recovered = InboxTracker::new(
            Arc::clone(&transport) as Arc<dyn InboxTransport>,
            Address::new(INBOX_ID),
            InboxStore::new(&dir),
            3,
            1_000,
            None,
        );
        assert_eq!(recovered.settle_cursor().unwrap(), 1);
        assert_eq!(
            recovered.halt_check(11).unwrap(),
            HaltCheck::Clear,
            "the recovered inclusion must not stall re-settlement"
        );
        let resubmit: Vec<u64> = recovered
            .pending_submissions()
            .unwrap()
            .into_iter()
            .map(|s| s.nonce)
            .collect();
        assert_eq!(resubmit, vec![1]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn settle_cursor_counts_included_nonces() {
        let r = rig(3, 0, &[(0, b"a"), (1, b"b"), (2, b"c")], 3);
        r.tracker.sync(1).await.unwrap();
        assert_eq!(r.tracker.settle_cursor().unwrap(), 0);

        r.tracker
            .observe_transactions(2, &[bytes_of(b"a"), bytes_of(b"b")])
            .unwrap();
        assert_eq!(r.tracker.settle_cursor().unwrap(), 2);
    }

    #[tokio::test]
    async fn halt_gate_refuses_only_past_the_deadline() {
        let r = rig(1, 0, &[(0, b"tx-a")], 3);
        r.tracker.sync(10).await.unwrap(); // deadline_height = 13

        assert_eq!(r.tracker.halt_check(11).unwrap(), HaltCheck::Clear);
        assert_eq!(r.tracker.halt_check(13).unwrap(), HaltCheck::Clear);
        assert_eq!(
            r.tracker.halt_check(14).unwrap(),
            HaltCheck::Halt {
                nonce: 0,
                deadline_height: 13,
                next_height: 14,
            }
        );
    }

    #[tokio::test]
    async fn halt_gate_clears_once_the_overdue_transaction_is_included() {
        // Late inclusion self-heals, mirroring the Move-level property: the
        // sequencer can always end the settlement pause by including the tx.
        let r = rig(1, 0, &[(0, b"tx-a")], 3);
        r.tracker.sync(10).await.unwrap();

        assert!(matches!(
            r.tracker.halt_check(20).unwrap(),
            HaltCheck::Halt { .. }
        ));
        r.tracker
            .observe_transactions(20, &[bytes_of(b"tx-a")])
            .unwrap();
        assert_eq!(r.tracker.halt_check(21).unwrap(), HaltCheck::Clear);
    }

    #[tokio::test]
    async fn halt_gate_ignores_included_transactions() {
        let r = rig(1, 0, &[(0, b"tx-a")], 3);
        r.tracker.sync(10).await.unwrap();
        r.tracker
            .observe_transactions(11, &[bytes_of(b"tx-a")])
            .unwrap();
        assert_eq!(r.tracker.halt_check(500).unwrap(), HaltCheck::Clear);
    }

    #[tokio::test]
    async fn halt_gate_audits_every_pending_deadline_not_just_the_first_nonce() {
        // Deadline heights are NOT non-decreasing in nonce order across a
        // budget shift: an operator narrowing (or any later, smaller chain
        // window) gives a nonce tracked after the shift a smaller block
        // budget than one tracked before it, so the later nonce can carry
        // the earlier deadline. The gate must audit every pending deadline;
        // stopping at the first tracked nonce would settle past a live
        // deadline and leave the refusal to the contract's abort loop.
        let dir = tmp_dir();
        let transport = Arc::new(MockTransport::with_inbox(1, 0, &[(0, b"tx-a")]));
        {
            let tracker = InboxTracker::new(
                Arc::clone(&transport) as Arc<dyn InboxTransport>,
                Address::new(INBOX_ID),
                InboxStore::new(&dir),
                600,
                1_000,
                None,
            );
            let fresh = tracker.sync(100).await.unwrap();
            assert_eq!(fresh[0].deadline_height, 700);
            // (budget shift: the operator narrows the window on chain)
        }
        let inbox_id = Address::new(INBOX_ID);
        let package = Address::new(PACKAGE_ID);
        let mut mock = MockTransport::with_inbox(2, 0, &[(0, b"tx-a"), (1, b"tx-b")]);
        mock.objects
            .insert(podseq_sui::deadline::SUI_CLOCK_ID, clock_bytes(1_000_000));
        mock.objects.insert(
            podseq_sui::inbox::window_field_id(inbox_id, package),
            window_field_bytes(120_000),
        );
        let transport = Arc::new(mock);
        let tracker = InboxTracker::new(
            Arc::clone(&transport) as Arc<dyn InboxTransport>,
            inbox_id,
            InboxStore::new(&dir),
            600,
            1_000,
            Some(package),
        );
        let fresh = tracker.sync(102).await.unwrap();
        assert_eq!(fresh.len(), 1, "nonce 0 is already tracked");
        assert_eq!(fresh[0].deadline_height, 222);

        // Nonce 1's deadline (222) passed at 300 while nonce 0's (700) has
        // not: the gate must refuse settlement naming the overdue nonce.
        assert_eq!(
            tracker.halt_check(300).unwrap(),
            HaltCheck::Halt {
                nonce: 1,
                deadline_height: 222,
                next_height: 300,
            }
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn halt_gate_names_the_most_overdue_nonce() {
        // Two pending deadlines past the consult height: the halt names the
        // smaller deadline height (equal deadlines keep the lowest nonce,
        // the snapshot's iteration order).
        let dir = tmp_dir();
        let transport = Arc::new(MockTransport::with_inbox(1, 0, &[(0, b"tx-a")]));
        {
            let tracker = InboxTracker::new(
                Arc::clone(&transport) as Arc<dyn InboxTransport>,
                Address::new(INBOX_ID),
                InboxStore::new(&dir),
                5,
                1_000,
                None,
            );
            let fresh = tracker.sync(100).await.unwrap();
            assert_eq!(fresh[0].deadline_height, 105);
        }
        let inbox_id = Address::new(INBOX_ID);
        let package = Address::new(PACKAGE_ID);
        let mut mock = MockTransport::with_inbox(2, 0, &[(0, b"tx-a"), (1, b"tx-b")]);
        mock.objects
            .insert(podseq_sui::deadline::SUI_CLOCK_ID, clock_bytes(1_000_000));
        mock.objects.insert(
            podseq_sui::inbox::window_field_id(inbox_id, package),
            window_field_bytes(3_000),
        );
        let transport = Arc::new(mock);
        let tracker = InboxTracker::new(
            Arc::clone(&transport) as Arc<dyn InboxTransport>,
            inbox_id,
            InboxStore::new(&dir),
            5,
            1_000,
            Some(package),
        );
        let fresh = tracker.sync(101).await.unwrap();
        assert_eq!(fresh[0].deadline_height, 104);

        // Both overdue at 200: nonce 1's deadline (104) beats nonce 0's
        // (105) — the more overdue one is named.
        assert_eq!(
            tracker.halt_check(200).unwrap(),
            HaltCheck::Halt {
                nonce: 1,
                deadline_height: 104,
                next_height: 200,
            }
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn observe_inclusion_marks_from_a_receipt() {
        // Crash-recovery path: a receipt guard finds the tx mined, the marker
        // lands without a pool re-send.
        let r = rig(1, 0, &[(0, b"tx-a")], 3);
        r.tracker.sync(10).await.unwrap();

        r.tracker.observe_inclusion(0, 12).unwrap();
        assert_eq!(r.tracker.settle_cursor().unwrap(), 1);
        r.tracker.observe_inclusion(0, 12).unwrap(); // idempotent replay
        assert_eq!(r.tracker.settle_cursor().unwrap(), 1);
    }

    #[test]
    fn deadline_blocks_derived_from_window_and_block_time() {
        // 10-minute window at the default 2 s block time, per the Move docs.
        assert_eq!(deadline_blocks_for(600_000, 2_000), 300);
        assert_eq!(deadline_blocks_for(600_000, 1_000), 600);
        // ceil, not floor: a 3 s block time must not under-budget the window.
        assert_eq!(deadline_blocks_for(600_000, 3_000), 200);
        // A zero block time degenerates to one-block budgeting, not a panic.
        assert_eq!(deadline_blocks_for(600_000, 0), 600_000);
    }

    // ---------- chain-derived window budget ----------

    /// Stand-in deployed package id for window dynamic-field derivation.
    const PACKAGE_ID: [u8; 32] = [0x77; 32];

    /// Mirror of the shared `Clock` object BCS: id + timestamp_ms.
    fn clock_bytes(now_ms: u64) -> Vec<u8> {
        let mut bytes = vec![0u8; 32];
        bytes.extend_from_slice(&now_ms.to_le_bytes());
        bytes
    }

    /// Mirror of `Field<inbox::WindowKey, u64>`: id + value.
    fn window_field_bytes(value: u64) -> Vec<u8> {
        let mut bytes = vec![0xee; 32];
        bytes.push(0x00); // the fieldless key's dummy_field wire byte
        bytes.extend_from_slice(&value.to_le_bytes());
        bytes
    }

    /// Mirror of `Field<inbox::PendingWindowKey, inbox::PendingWindow>`:
    /// id + new_window_ms + effective_at_ms.
    fn pending_window_field_bytes(new_window_ms: u64, effective_at_ms: u64) -> Vec<u8> {
        let mut bytes = vec![0xef; 32];
        bytes.push(0x00); // the fieldless key's dummy_field wire byte
        bytes.extend_from_slice(&new_window_ms.to_le_bytes());
        bytes.extend_from_slice(&effective_at_ms.to_le_bytes());
        bytes
    }

    /// A rig whose tracker derives its block budget from the chain: the
    /// default window (600_000 ms) is the seed at a 1_000 ms block time, so
    /// the un-refreshed budget is 600 blocks.
    fn rig_window(mut mock: MockTransport) -> TestRig {
        let dir = tmp_dir();
        mock.objects
            .insert(podseq_sui::deadline::SUI_CLOCK_ID, clock_bytes(1_000_000));
        let transport = Arc::new(mock);
        let tracker = InboxTracker::new(
            Arc::clone(&transport) as Arc<dyn InboxTransport>,
            Address::new(INBOX_ID),
            InboxStore::new(&dir),
            deadline_blocks_for(600_000, 1_000),
            1_000,
            Some(Address::new(PACKAGE_ID)),
        );
        TestRig { tracker, dir }
    }

    #[tokio::test]
    async fn sync_derives_the_block_budget_from_the_chain_window() {
        let inbox_id = Address::new(INBOX_ID);
        let package = Address::new(PACKAGE_ID);
        let mut mock = MockTransport::with_inbox(1, 0, &[(0, b"tx-a")]);
        mock.objects.insert(
            podseq_sui::inbox::window_field_id(inbox_id, package),
            window_field_bytes(120_000),
        );
        let r = rig_window(mock);

        // Seeded at 600 blocks; the narrowed on-chain window applies from the
        // first sync: fresh submissions anchor at height + 120.
        let fresh = r.tracker.sync(10).await.unwrap();
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].deadline_height, 130);
    }

    #[tokio::test]
    async fn sync_keeps_the_seeded_budget_without_window_state() {
        let r = rig_window(MockTransport::with_inbox(1, 0, &[(0, b"tx-a")]));

        // No override, no staging: the default window applies (600 blocks at
        // a 1_000 ms block time).
        let fresh = r.tracker.sync(10).await.unwrap();
        assert_eq!(fresh[0].deadline_height, 610);
    }

    #[tokio::test]
    async fn sync_applies_an_elapsed_staged_widening() {
        let inbox_id = Address::new(INBOX_ID);
        let package = Address::new(PACKAGE_ID);
        let mut mock = MockTransport::with_inbox(1, 0, &[(0, b"tx-a")]);
        mock.objects.insert(
            podseq_sui::inbox::pending_window_field_id(inbox_id, package),
            pending_window_field_bytes(1_800_000, 900_000),
        );
        let r = rig_window(mock);

        // The staging elapsed (clock 1_000_000 >= effective 900_000): the
        // widened window applies without any transaction.
        let fresh = r.tracker.sync(10).await.unwrap();
        assert_eq!(fresh[0].deadline_height, 1_810);
    }

    #[tokio::test]
    async fn sync_ignores_an_unelapsed_staged_widening() {
        let inbox_id = Address::new(INBOX_ID);
        let package = Address::new(PACKAGE_ID);
        let mut mock = MockTransport::with_inbox(1, 0, &[(0, b"tx-a")]);
        mock.objects.insert(
            podseq_sui::inbox::pending_window_field_id(inbox_id, package),
            pending_window_field_bytes(1_800_000, 2_000_000),
        );
        let r = rig_window(mock);

        // Staged but not yet effective: the default still applies.
        let fresh = r.tracker.sync(10).await.unwrap();
        assert_eq!(fresh[0].deadline_height, 610);
    }

    #[tokio::test]
    async fn sync_keeps_the_previous_budget_when_the_window_read_fails() {
        let inbox_id = Address::new(INBOX_ID);
        let package = Address::new(PACKAGE_ID);
        let mut mock = MockTransport::with_inbox(1, 0, &[(0, b"tx-a")]);
        mock.objects.insert(
            podseq_sui::inbox::window_field_id(inbox_id, package),
            window_field_bytes(120_000),
        );
        mock.fail_ids
            .insert(podseq_sui::inbox::window_field_id(inbox_id, package));
        let r = rig_window(mock);

        // The window read is degraded, the inbox read is not: sync proceeds,
        // submissions keep the seeded budget, no pause.
        let fresh = r.tracker.sync(10).await.unwrap();
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].deadline_height, 610);
    }

    #[test]
    fn from_config_is_none_without_an_inbox() {
        let dir = tmp_dir();
        let sui = SuiConfig::default();
        let integration =
            InboxIntegration::from_config(&sui, "http://localhost:8545", &dir, 2_000, None)
                .unwrap();
        assert!(integration.is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn from_config_wires_the_tracker_with_the_window_package() {
        let dir = tmp_dir();
        let sui = SuiConfig {
            inbox_id: Some(format!("0x{}", hex_str(&[0x11; 32]))),
            settlement_package_id: Some(format!("0x{}", hex_str(&[0x77; 32]))),
            ..SuiConfig::default()
        };
        let integration =
            InboxIntegration::from_config(&sui, "http://localhost:8545", &dir, 1_000, None)
                .unwrap();
        assert!(
            integration.is_some(),
            "an inbox id assembles the integration"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn pointer_follow_assembles_only_when_enabled_and_ids_are_set() {
        // Disabled: never follows, ids or not.
        let sui = SuiConfig {
            follow_package_pointer: false,
            registry_id: Some(format!("0x{}", hex_str(&[0x33; 32]))),
            settlement_package_id: Some(format!("0x{}", hex_str(&[0x77; 32]))),
            ..SuiConfig::default()
        };
        assert!(PointerFollow::from_config(&sui).is_none());

        // Enabled with both ids: follows.
        let sui = SuiConfig {
            follow_package_pointer: true,
            registry_id: Some(format!("0x{}", hex_str(&[0x33; 32]))),
            settlement_package_id: Some(format!("0x{}", hex_str(&[0x77; 32]))),
            ..SuiConfig::default()
        };
        assert!(PointerFollow::from_config(&sui).is_some());

        // Missing registry id: no follower (the pointer read is unreachable).
        let sui = SuiConfig {
            follow_package_pointer: true,
            registry_id: None,
            settlement_package_id: Some(format!("0x{}", hex_str(&[0x77; 32]))),
            ..SuiConfig::default()
        };
        assert!(PointerFollow::from_config(&sui).is_none());

        // Missing Registry id: no follower — the field is derived from the
        // Registry.
        let sui = SuiConfig {
            follow_package_pointer: true,
            registry_id: None,
            settlement_package_id: Some(format!("0x{}", hex_str(&[0x66; 32]))),
            ..SuiConfig::default()
        };
        assert!(PointerFollow::from_config(&sui).is_none());
    }

    #[test]
    fn from_config_attaches_the_pointer_follower() {
        let dir = tmp_dir();
        let sui = SuiConfig {
            inbox_id: Some(format!("0x{}", hex_str(&[0x11; 32]))),
            registry_id: Some(format!("0x{}", hex_str(&[0x33; 32]))),
            settlement_package_id: Some(format!("0x{}", hex_str(&[0x77; 32]))),
            ..SuiConfig::default()
        };
        let integration =
            InboxIntegration::from_config(&sui, "http://localhost:8545", &dir, 1_000, None)
                .unwrap()
                .unwrap();
        assert!(integration.pointer_follow().is_some());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn from_config_tolerates_a_missing_package_id() {
        // Without a package id the window stays at the seeded default; the
        // integration still assembles.
        let dir = tmp_dir();
        let sui = SuiConfig {
            inbox_id: Some(format!("0x{}", hex_str(&[0x11; 32]))),
            settlement_package_id: None,
            ..SuiConfig::default()
        };
        let integration =
            InboxIntegration::from_config(&sui, "http://localhost:8545", &dir, 1_000, None)
                .unwrap();
        assert!(integration.is_some());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn from_config_rejects_a_malformed_package_id() {
        let dir = tmp_dir();
        let sui = SuiConfig {
            inbox_id: Some(format!("0x{}", hex_str(&[0x11; 32]))),
            settlement_package_id: Some("not-an-address".into()),
            ..SuiConfig::default()
        };
        assert!(matches!(
            InboxIntegration::from_config(&sui, "http://localhost:8545", &dir, 1_000, None),
            Err(TrackerError::Corrupt(msg)) if msg.contains("settlement_package_id")
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn from_config_rejects_a_malformed_inbox_id() {
        let dir = tmp_dir();
        let sui = SuiConfig {
            inbox_id: Some("also-not-an-address".into()),
            settlement_package_id: Some(format!("0x{}", hex_str(&[0x77; 32]))),
            ..SuiConfig::default()
        };
        assert!(matches!(
            InboxIntegration::from_config(&sui, "http://localhost:8545", &dir, 1_000, None),
            Err(TrackerError::Corrupt(msg)) if msg.contains("inbox_id")
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Lowercase hex without a prefix (Address's Display form).
    fn hex_str(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    // --- poll_pass: per-submission isolation and classification ---
    //
    // The pool refuses bytes it cannot decode, and the on-chain deadline
    // turns a permanently refused entry into a chain halt by design. The
    // poller's job is containment: one refused nonce must not starve later
    // nonces, transport hiccups must not abort the pass, and repeat
    // failures must not spam the log on every interval.

    /// One scripted reply for [`RpcStub`].
    enum Reply {
        Result(serde_json::Value),
        Error(i64, String),
        /// Close the connection without answering: a transport failure.
        Drop,
    }

    /// Minimal HTTP/1.1 JSON-RPC stub standing in for the L2 node. Each
    /// request pops the next scripted reply (FIFO); every served method is
    /// recorded for order assertions, and `eth_sendRawTransaction` params
    /// are recorded so tests can decode what was actually submitted.
    struct RpcStub {
        url: String,
        replies: Arc<std::sync::Mutex<std::collections::VecDeque<Reply>>>,
        served: Arc<std::sync::Mutex<Vec<String>>>,
        sent_raw: Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl RpcStub {
        fn spawn(replies: Vec<Reply>) -> Self {
            let replies = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from(
                replies,
            )));
            let replies_for_task = Arc::clone(&replies);
            let served: Arc<std::sync::Mutex<Vec<String>>> =
                Arc::new(std::sync::Mutex::new(Vec::new()));
            let served_for_task = Arc::clone(&served);
            let sent_raw: Arc<std::sync::Mutex<Vec<String>>> =
                Arc::new(std::sync::Mutex::new(Vec::new()));
            let sent_raw_for_task = Arc::clone(&sent_raw);
            let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = std_listener.local_addr().unwrap();
            std_listener.set_nonblocking(true).unwrap();
            let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let replies = Arc::clone(&replies_for_task);
                    let served = Arc::clone(&served_for_task);
                    let sent_raw = Arc::clone(&sent_raw_for_task);
                    tokio::spawn(async move {
                        let Some(body) = read_json_body(&mut sock).await else {
                            return;
                        };
                        let request = serde_json::from_slice::<serde_json::Value>(&body).ok();
                        let method = request.as_ref().and_then(|v| {
                            v.get("method").and_then(|m| m.as_str()).map(str::to_owned)
                        });
                        if let Some(m) = method {
                            served.lock().unwrap().push(m.clone());
                            if m == "eth_sendRawTransaction" {
                                if let Some(raw) = request
                                    .as_ref()
                                    .and_then(|v| v.get("params"))
                                    .and_then(|p| p.get(0))
                                    .and_then(|p| p.as_str())
                                {
                                    sent_raw.lock().unwrap().push(raw.to_string());
                                }
                            }
                        }
                        let reply = replies.lock().unwrap().pop_front();
                        match reply {
                            Some(Reply::Result(value)) => {
                                let payload = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "result": value });
                                write_response(&mut sock, &payload.to_string()).await;
                            }
                            Some(Reply::Error(code, message)) => {
                                let payload = serde_json::json!({
                                    "jsonrpc": "2.0", "id": 1,
                                    "error": { "code": code, "message": message }
                                });
                                write_response(&mut sock, &payload.to_string()).await;
                            }
                            Some(Reply::Drop) | None => {}
                        }
                    });
                }
            });
            Self {
                url: format!("http://{addr}"),
                replies,
                served,
                sent_raw,
            }
        }

        fn served(&self) -> Vec<String> {
            self.served.lock().unwrap().clone()
        }

        fn sent_raw(&self) -> Vec<String> {
            self.sent_raw.lock().unwrap().clone()
        }

        fn unserved(&self) -> usize {
            self.replies.lock().unwrap().len()
        }
    }

    async fn read_json_body(sock: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
        use tokio::io::AsyncReadExt;
        let mut head = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            let n = sock.read(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            head.extend_from_slice(&buf[..n]);
            if let Some(pos) = find_subslice(&head, b"\r\n\r\n") {
                let len: usize = std::str::from_utf8(&head[..pos])
                    .ok()?
                    .lines()
                    .find_map(|l| {
                        let (name, value) = l.split_once(':')?;
                        name.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse().ok())
                    })
                    .flatten()?;
                let mut body = head[pos + 4..].to_vec();
                while body.len() < len {
                    let n = sock.read(&mut buf).await.ok()?;
                    if n == 0 {
                        return None;
                    }
                    body.extend_from_slice(&buf[..n]);
                }
                body.truncate(len);
                return Some(body);
            }
        }
    }

    async fn write_response(sock: &mut tokio::net::TcpStream, body: &str) {
        use tokio::io::AsyncWriteExt;
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = sock.write_all(head.as_bytes()).await;
        let _ = sock.write_all(body.as_bytes()).await;
        let _ = sock.flush().await;
    }

    fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|w| w == needle)
    }

    /// Tracker backed by a shared handle (the poll pass needs the Arc form)
    /// over a store in a temp dir; `Drop` cleans the dir.
    struct PollRig {
        tracker: Arc<InboxTracker>,
        dir: std::path::PathBuf,
    }

    fn poll_rig(pending: &[(u64, &[u8])]) -> PollRig {
        let dir = tmp_dir();
        let transport = Arc::new(MockTransport::with_inbox(pending.len() as u64, 0, pending));
        let tracker = Arc::new(InboxTracker::new(
            Arc::clone(&transport) as Arc<dyn InboxTransport>,
            Address::new(INBOX_ID),
            InboxStore::new(&dir),
            3,
            1_000,
            None,
        ));
        PollRig { tracker, dir }
    }

    impl Drop for PollRig {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.dir).ok();
        }
    }

    #[tokio::test]
    async fn poll_pass_submits_every_pending_nonce_despite_a_pool_rejection() {
        let r = poll_rig(&[(0, b"tx-a"), (1, b"tx-b")]);
        r.tracker.sync(0).await.unwrap();
        let stub = RpcStub::spawn(vec![
            Reply::Result(serde_json::Value::Null),
            Reply::Error(-32000, "invalid: failed to decode".into()),
            Reply::Result(serde_json::Value::Null),
            Reply::Result(serde_json::json!("0xabc")),
        ]);
        let integration = InboxIntegration::from_parts(Arc::clone(&r.tracker), stub.url.clone());
        let metrics = PodseqMetrics::new();
        let mut state = PollState::default();

        poll_pass(&integration, &metrics, &mut state).await.unwrap();

        assert_eq!(
            stub.served(),
            [
                "eth_getTransactionReceipt",
                "eth_sendRawTransaction",
                "eth_getTransactionReceipt",
                "eth_sendRawTransaction",
            ],
            "a rejected first nonce must not starve the second nonce's submission"
        );
        assert_eq!(stub.unserved(), 0, "every scripted call must be made");
    }

    #[tokio::test]
    async fn poll_pass_keeps_submitting_when_the_receipt_guard_transport_fails() {
        let r = poll_rig(&[(0, b"tx-a"), (1, b"tx-b")]);
        r.tracker.sync(0).await.unwrap();
        let stub = RpcStub::spawn(vec![
            Reply::Drop,
            Reply::Result(serde_json::Value::Null),
            Reply::Result(serde_json::json!("0xabc")),
        ]);
        let integration = InboxIntegration::from_parts(Arc::clone(&r.tracker), stub.url.clone());
        let metrics = PodseqMetrics::new();
        let mut state = PollState::default();

        poll_pass(&integration, &metrics, &mut state).await.unwrap();

        assert_eq!(
            stub.served().last().map(String::as_str),
            Some("eth_sendRawTransaction"),
            "a dead receipt guard on the first nonce must not stop the second"
        );
        assert_eq!(stub.unserved(), 0);
        assert!(
            state.warned.contains_key(&0),
            "the guard failure must be recorded for the first nonce"
        );
        assert!(
            !state.warned.contains_key(&1),
            "the second nonce submitted cleanly"
        );
    }

    #[tokio::test]
    async fn poll_pass_classifies_a_pool_rejection_and_counts_the_failure() {
        let r = poll_rig(&[(0, b"garbage")]);
        r.tracker.sync(0).await.unwrap();
        let stub = RpcStub::spawn(vec![
            Reply::Result(serde_json::Value::Null),
            Reply::Error(-32000, "transaction failed to decode".into()),
        ]);
        let integration = InboxIntegration::from_parts(Arc::clone(&r.tracker), stub.url.clone());
        let metrics = PodseqMetrics::new();
        let mut state = PollState::default();

        poll_pass(&integration, &metrics, &mut state).await.unwrap();

        assert!(
            state.warned.contains_key(&0),
            "a pool rejection records the nonce as failed"
        );
        let mut buffer = String::new();
        prometheus_client::encoding::text::encode(&mut buffer, &metrics.registry).unwrap();
        assert!(buffer.contains("podseq_inbox_submit_failures_total 1"));
        assert!(
            !r.tracker.pending_submissions().unwrap().is_empty(),
            "a rejected submission stays pending"
        );
    }

    #[tokio::test]
    async fn poll_pass_syncs_an_already_mined_nonce_without_resubmitting() {
        let r = poll_rig(&[(0, b"tx-a")]);
        r.tracker.sync(0).await.unwrap();
        let stub = RpcStub::spawn(vec![Reply::Result(serde_json::json!({
            "blockNumber": "0x7"
        }))]);
        let integration = InboxIntegration::from_parts(Arc::clone(&r.tracker), stub.url.clone());
        let metrics = PodseqMetrics::new();
        let mut state = PollState::default();

        poll_pass(&integration, &metrics, &mut state).await.unwrap();

        assert_eq!(
            stub.served(),
            ["eth_getTransactionReceipt"],
            "a mined nonce syncs its marker and is never re-sent"
        );
        assert!(r.tracker.pending_submissions().unwrap().is_empty());
        assert_eq!(r.tracker.settle_cursor().unwrap(), 1);
    }

    #[test]
    fn should_warn_flags_the_first_failure_only_until_the_message_changes() {
        let mut state = PollState::default();
        assert!(state.should_warn(4, "boom"));
        assert!(
            !state.should_warn(4, "boom"),
            "the same failure stays quiet"
        );
        assert!(
            state.should_warn(4, "different"),
            "a changed outcome warns again"
        );
        assert!(state.should_warn(5, "boom"), "a fresh nonce warns");
        state.clear(4);
        assert!(state.should_warn(4, "boom"), "a cleared nonce warns again");
    }

    #[tokio::test]
    async fn poll_pass_rewarns_after_an_intervening_success() {
        let r = poll_rig(&[(0, b"tx-a")]);
        r.tracker.sync(0).await.unwrap();
        let stub = RpcStub::spawn(vec![
            Reply::Result(serde_json::Value::Null),
            Reply::Error(-32000, "still garbage".into()),
            Reply::Result(serde_json::Value::Null),
            Reply::Result(serde_json::json!("0xabc")),
            Reply::Result(serde_json::Value::Null),
            Reply::Error(-32000, "rejected later".into()),
        ]);
        let integration = InboxIntegration::from_parts(Arc::clone(&r.tracker), stub.url.clone());
        let metrics = PodseqMetrics::new();
        let mut state = PollState::default();

        poll_pass(&integration, &metrics, &mut state).await.unwrap();
        assert_eq!(
            state.warned.get(&0).map(String::as_str),
            Some("pool rejected the submission: still garbage")
        );

        poll_pass(&integration, &metrics, &mut state).await.unwrap();
        assert!(
            state.warned.is_empty(),
            "an accepted submission clears the warning state"
        );
        assert!(
            !r.tracker.pending_submissions().unwrap().is_empty(),
            "pool acceptance is not inclusion; the nonce stays pending"
        );

        poll_pass(&integration, &metrics, &mut state).await.unwrap();
        assert_eq!(
            state.warned.get(&0).map(String::as_str),
            Some("pool rejected the submission: rejected later")
        );
        let mut buffer = String::new();
        prometheus_client::encoding::text::encode(&mut buffer, &metrics.registry).unwrap();
        assert!(buffer.contains("podseq_inbox_submit_failures_total 2"));
    }

    // --- carrier transactions: the pool refused the bytes themselves ---

    use alloy_consensus::SignableTransaction;
    use alloy_sol_types::SolCall;

    fn carrier_test_signer() -> CarrierSigner {
        CarrierSigner::new(alloy_signer_local::PrivateKeySigner::from_slice(&[0x22u8; 32]).unwrap())
    }

    /// Decodes a recorded `eth_sendRawTransaction` hex param into a typed
    /// envelope.
    fn decode_envelope(raw_hex: &str) -> alloy_consensus::TxEnvelope {
        use alloy_eips::eip2718::Decodable2718;
        let raw = hex::decode(raw_hex.trim_start_matches("0x")).unwrap();
        alloy_consensus::TxEnvelope::decode_2718(&mut raw.as_slice()).unwrap()
    }

    #[tokio::test]
    async fn carrier_wraps_pool_rejected_bytes_and_persists_the_hash() {
        let r = poll_rig(&[(0, b"garbage")]);
        r.tracker.sync(0).await.unwrap();
        // Receipt miss for the raw bytes, pool rejection of the raw bytes,
        // then the three signing parameters (concurrent, so any order), then
        // pool acceptance of the carrier.
        let stub = RpcStub::spawn(vec![
            Reply::Result(serde_json::Value::Null),
            Reply::Error(-32000, "invalid: failed to decode".into()),
            Reply::Result(serde_json::json!("0x1")),
            Reply::Result(serde_json::json!("0x1")),
            Reply::Result(serde_json::json!("0x1")),
            Reply::Result(serde_json::json!("0xcarrier")),
        ]);
        let integration = InboxIntegration::from_parts(Arc::clone(&r.tracker), stub.url.clone())
            .with_carrier(carrier_test_signer());
        let metrics = PodseqMetrics::new();
        let mut state = PollState::default();

        poll_pass(&integration, &metrics, &mut state).await.unwrap();

        assert_eq!(
            stub.sent_raw().len(),
            2,
            "the raw bytes and then the carrier"
        );
        let envelope = decode_envelope(
            stub.sent_raw()
                .iter()
                .find(|raw| raw.starts_with("0x02"))
                .expect("a typed envelope was submitted"),
        );
        assert_eq!(
            envelope.hash(),
            &r.tracker.pending_submissions().unwrap()[0]
                .carrier_hash
                .expect("carrier hash persisted"),
            "the persisted hash is the carrier's tx hash"
        );
        match envelope {
            alloy_consensus::TxEnvelope::Eip1559(signed) => {
                let (tx, signature, _) = signed.into_parts();
                let from = signature
                    .recover_address_from_prehash(&tx.signature_hash())
                    .unwrap();
                assert_eq!(from, carrier_test_signer().address());
                assert_eq!(
                    tx.to,
                    alloy_primitives::TxKind::Call(
                        crate::carrier::CARRIER_PREDEPLOY_ADDRESS_HEX
                            .parse()
                            .unwrap()
                    )
                );
                let call = crate::carrier::ICarrier::carryCall::abi_decode(&tx.input).unwrap();
                assert_eq!(call.nonce, alloy_primitives::U256::from(0));
                assert_eq!(call.data.as_ref(), b"garbage");
            }
            other => panic!("expected an eip1559 carrier, got {other:?}"),
        }

        let mut buffer = String::new();
        prometheus_client::encoding::text::encode(&mut buffer, &metrics.registry).unwrap();
        assert!(buffer.contains("podseq_inbox_carriers_total 1"));
        assert!(
            !buffer.contains("podseq_inbox_submit_failures_total 1"),
            "the raw rejection is not a failure when a carrier carried it"
        );
    }

    #[tokio::test]
    async fn carrier_in_flight_waits_without_resubmitting() {
        let r = poll_rig(&[(0, b"garbage")]);
        r.tracker.sync(0).await.unwrap();
        r.tracker
            .record_carrier_hash(0, Some(keccak256(b"carrier")))
            .unwrap();
        let stub = RpcStub::spawn(vec![
            Reply::Result(serde_json::Value::Null),
            Reply::Result(serde_json::Value::Null),
            Reply::Result(serde_json::json!({ "hash": "0x1" })),
        ]);
        let integration = InboxIntegration::from_parts(Arc::clone(&r.tracker), stub.url.clone())
            .with_carrier(carrier_test_signer());
        let metrics = PodseqMetrics::new();
        let mut state = PollState::default();

        poll_pass(&integration, &metrics, &mut state).await.unwrap();

        assert_eq!(
            stub.served(),
            [
                "eth_getTransactionReceipt",
                "eth_getTransactionReceipt",
                "eth_getTransactionByHash",
            ],
            "no receipt yet but the pool knows the hash: wait, never re-sign"
        );
        assert!(stub.sent_raw().is_empty());
        assert_eq!(
            r.tracker.pending_submissions().unwrap()[0].carrier_hash,
            Some(keccak256(b"carrier")),
            "an in-flight carrier keeps its recorded hash"
        );
        let _ = state;
    }

    #[tokio::test]
    async fn carrier_mined_marks_inclusion() {
        let r = poll_rig(&[(0, b"garbage")]);
        r.tracker.sync(0).await.unwrap();
        r.tracker
            .record_carrier_hash(0, Some(keccak256(b"carrier")))
            .unwrap();
        let stub = RpcStub::spawn(vec![
            Reply::Result(serde_json::Value::Null),
            Reply::Result(serde_json::json!({ "blockNumber": "0x7" })),
        ]);
        let integration = InboxIntegration::from_parts(Arc::clone(&r.tracker), stub.url.clone())
            .with_carrier(carrier_test_signer());
        let metrics = PodseqMetrics::new();
        let mut state = PollState::default();

        poll_pass(&integration, &metrics, &mut state).await.unwrap();

        assert!(r.tracker.pending_submissions().unwrap().is_empty());
        assert_eq!(r.tracker.settle_cursor().unwrap(), 1);
        let _ = (metrics, state);
    }

    #[tokio::test]
    async fn carrier_lost_to_the_pool_is_cleared_and_re_signed() {
        let r = poll_rig(&[(0, b"garbage")]);
        r.tracker.sync(0).await.unwrap();
        let stale = keccak256(b"never-submitted");
        r.tracker.record_carrier_hash(0, Some(stale)).unwrap();
        let stub = RpcStub::spawn(vec![
            Reply::Result(serde_json::Value::Null),
            Reply::Result(serde_json::Value::Null),
            Reply::Result(serde_json::Value::Null),
            Reply::Error(-32000, "invalid: failed to decode".into()),
            Reply::Result(serde_json::json!("0x1")),
            Reply::Result(serde_json::json!("0x1")),
            Reply::Result(serde_json::json!("0x1")),
            Reply::Result(serde_json::json!("0xnew")),
        ]);
        let integration = InboxIntegration::from_parts(Arc::clone(&r.tracker), stub.url.clone())
            .with_carrier(carrier_test_signer());
        let metrics = PodseqMetrics::new();
        let mut state = PollState::default();

        poll_pass(&integration, &metrics, &mut state).await.unwrap();

        assert_eq!(
            stub.sent_raw().len(),
            2,
            "the raw bytes and then the re-signed carrier"
        );
        let fresh = decode_envelope(
            stub.sent_raw()
                .iter()
                .find(|raw| raw.starts_with("0x02"))
                .expect("a typed envelope was submitted"),
        );
        assert_eq!(
            r.tracker.pending_submissions().unwrap()[0].carrier_hash,
            Some(*fresh.hash()),
            "the fresh carrier's hash replaced the stale one"
        );
        let _ = (metrics, state);
    }

    #[tokio::test]
    async fn carrier_refused_by_the_pool_counts_a_failure_and_keeps_the_hash() {
        let r = poll_rig(&[(0, b"garbage")]);
        r.tracker.sync(0).await.unwrap();
        let stub = RpcStub::spawn(vec![
            Reply::Result(serde_json::Value::Null),
            Reply::Error(-32000, "invalid: failed to decode".into()),
            Reply::Result(serde_json::json!("0x1")),
            Reply::Result(serde_json::json!("0x1")),
            Reply::Result(serde_json::json!("0x1")),
            Reply::Error(-32000, "insufficient funds for gas".into()),
        ]);
        let integration = InboxIntegration::from_parts(Arc::clone(&r.tracker), stub.url.clone())
            .with_carrier(carrier_test_signer());
        let metrics = PodseqMetrics::new();
        let mut state = PollState::default();

        poll_pass(&integration, &metrics, &mut state).await.unwrap();

        assert_eq!(
            state.warned.get(&0).map(String::as_str),
            Some("pool rejected the submission: insufficient funds for gas"),
        );
        let mut buffer = String::new();
        prometheus_client::encoding::text::encode(&mut buffer, &metrics.registry).unwrap();
        assert!(buffer.contains("podseq_inbox_submit_failures_total 1"));
        assert!(
            r.tracker.pending_submissions().unwrap()[0]
                .carrier_hash
                .is_some(),
            "the recorded hash stays: the next pass checks it before re-signing"
        );
    }

    #[tokio::test]
    async fn transport_failure_on_the_raw_submission_never_carries() {
        let r = poll_rig(&[(0, b"tx-a")]);
        r.tracker.sync(0).await.unwrap();
        let stub = RpcStub::spawn(vec![Reply::Result(serde_json::Value::Null), Reply::Drop]);
        let integration = InboxIntegration::from_parts(Arc::clone(&r.tracker), stub.url.clone())
            .with_carrier(carrier_test_signer());
        let metrics = PodseqMetrics::new();
        let mut state = PollState::default();

        poll_pass(&integration, &metrics, &mut state).await.unwrap();

        assert_eq!(
            stub.served(),
            ["eth_getTransactionReceipt", "eth_sendRawTransaction"],
            "a call that never completed may still be in the pool: guard, do not carry"
        );
        let mut buffer = String::new();
        prometheus_client::encoding::text::encode(&mut buffer, &metrics.registry).unwrap();
        assert!(buffer.contains("podseq_inbox_submit_failures_total 1"));
        let _ = state;
    }

    /// A fully scripted [`SubmissionSink`] with a call log, so the seam tests
    /// pin the decision core's call ORDER (persist-before-pool) without
    /// sockets. The fuzz harness `carrier_inclusion` drives the same core
    /// through the same trait with adversarial scripts.
    struct ScriptedSink {
        carrier_configured: bool,
        raw_receipt: Result<Option<u64>, String>,
        carrier_receipt: Result<Option<u64>, String>,
        carrier_known: Result<bool, String>,
        raw_submit: Result<String, RawSubmitError>,
        carrier_submit: Result<String, RawSubmitError>,
        sign: Result<(B256, Vec<u8>), String>,
        persist: Result<(), String>,
        observe: Result<(), String>,
        submission_bytes: Vec<u8>,
        state: std::sync::Mutex<ScriptedState>,
    }

    #[derive(Default)]
    struct ScriptedState {
        carrier_hash: Option<B256>,
        log: Vec<&'static str>,
    }

    impl Default for ScriptedSink {
        fn default() -> Self {
            Self {
                carrier_configured: true,
                raw_receipt: Ok(None),
                carrier_receipt: Ok(None),
                carrier_known: Ok(false),
                raw_submit: Err(RawSubmitError::Rejected {
                    message: "scripted rejection".into(),
                }),
                carrier_submit: Ok("0xaccepted".into()),
                sign: Ok((B256::from([0xaa; 32]), vec![0xc0; 8])),
                persist: Ok(()),
                observe: Ok(()),
                submission_bytes: vec![1, 2, 3],
                state: std::sync::Mutex::new(ScriptedState::default()),
            }
        }
    }

    impl ScriptedSink {
        fn log(&self) -> Vec<&'static str> {
            self.state.lock().unwrap().log.clone()
        }
    }

    impl SubmissionSink for ScriptedSink {
        fn receipt_height(&self, hash: B256) -> SinkFuture<'_, anyhow::Result<Option<u64>>> {
            let carrier = hash == B256::from([0xbb; 32]);
            self.state.lock().unwrap().log.push("RawReceipt");
            let answer = if carrier {
                self.carrier_receipt.clone()
            } else {
                self.raw_receipt.clone()
            };
            Box::pin(std::future::ready(answer.map_err(|e| anyhow::anyhow!(e))))
        }

        fn tx_known(&self, _hash: B256) -> SinkFuture<'_, anyhow::Result<bool>> {
            self.state.lock().unwrap().log.push("Known");
            Box::pin(std::future::ready(
                self.carrier_known.clone().map_err(|e| anyhow::anyhow!(e)),
            ))
        }

        fn send_raw(&self, raw: Vec<u8>) -> SinkFuture<'_, Result<String, RawSubmitError>> {
            let carrier = raw != self.submission_bytes;
            self.state
                .lock()
                .unwrap()
                .log
                .push(if carrier { "SendRawCarrier" } else { "SendRaw" });
            Box::pin(std::future::ready({
                if carrier {
                    self.carrier_submit.clone()
                } else {
                    self.raw_submit.clone()
                }
                .map(|_| format!("0x{}", hex::encode(&raw)))
            }))
        }

        fn sign_carrier(
            &self,
            _nonce: u64,
            _raw: Vec<u8>,
        ) -> SinkFuture<'_, anyhow::Result<(B256, Vec<u8>)>> {
            self.state.lock().unwrap().log.push("Sign");
            Box::pin(std::future::ready(
                self.sign.clone().map_err(|e| anyhow::anyhow!(e)),
            ))
        }

        fn carrier_configured(&self) -> bool {
            self.carrier_configured
        }

        fn ledger(&self) -> &dyn SubmissionLedger {
            self
        }
    }

    impl SubmissionLedger for ScriptedSink {
        fn observe_inclusion(&self, _nonce: u64, _height: u64) -> Result<(), TrackerError> {
            let mut state = self.state.lock().unwrap();
            state.log.push("Included");
            self.observe.clone().map_err(TrackerError::Corrupt)
        }

        fn record_carrier_hash(&self, _nonce: u64, hash: Option<B256>) -> Result<(), TrackerError> {
            let mut state = self.state.lock().unwrap();
            state.log.push(if self.persist.is_ok() {
                "Persist"
            } else {
                "PersistErr"
            });
            self.persist.clone().map_err(TrackerError::Corrupt)?;
            state.carrier_hash = hash;
            Ok(())
        }
    }

    #[tokio::test]
    async fn carrier_is_persisted_before_it_enters_the_pool() {
        let sink = ScriptedSink::default();
        let metrics = PodseqMetrics::new();
        let mut state = PollState::default();
        let submission = TrackedSubmission {
            nonce: 4,
            tx_bytes: sink.submission_bytes.clone(),
            tx_hash: B256::from([0x22; 32]),
            carrier_hash: None,
            deadline_ms: 1,
            deadline_height: 10,
            first_seen_height: 1,
        };

        process_submission(&sink, &metrics, &mut state, &submission)
            .await
            .unwrap();

        assert_eq!(
            sink.log(),
            ["RawReceipt", "SendRaw", "Sign", "Persist", "SendRawCarrier"],
            "the carrier hash is durable before the carrier can enter the pool"
        );
        let mut buffer = String::new();
        prometheus_client::encoding::text::encode(&mut buffer, &metrics.registry).unwrap();
        assert!(buffer.contains("podseq_inbox_carriers_total 1"));
        assert!(!buffer.contains("podseq_inbox_submit_failures_total 1"));
        assert!(sink.state.lock().unwrap().carrier_hash.is_some());
    }

    #[tokio::test]
    async fn a_persist_failure_keeps_the_carrier_out_of_the_pool() {
        let sink = ScriptedSink {
            persist: Err("disk full".into()),
            ..ScriptedSink::default()
        };
        let metrics = PodseqMetrics::new();
        let mut state = PollState::default();
        let submission = TrackedSubmission {
            nonce: 4,
            tx_bytes: sink.submission_bytes.clone(),
            tx_hash: B256::from([0x22; 32]),
            carrier_hash: None,
            deadline_ms: 1,
            deadline_height: 10,
            first_seen_height: 1,
        };

        process_submission(&sink, &metrics, &mut state, &submission)
            .await
            .unwrap();

        assert_eq!(
            sink.log(),
            ["RawReceipt", "SendRaw", "Sign", "PersistErr"],
            "no pool call after a failed persist: a submitted carrier nobody \
             watches is a lost inclusion"
        );
        let mut buffer = String::new();
        prometheus_client::encoding::text::encode(&mut buffer, &metrics.registry).unwrap();
        assert!(buffer.contains("podseq_inbox_submit_failures_total 1"));
        assert!(!buffer.contains("podseq_inbox_carriers_total 1"));
    }

    #[tokio::test]
    async fn an_inclusion_store_error_aborts_the_pass() {
        let sink = ScriptedSink {
            raw_receipt: Ok(Some(7)),
            observe: Err("corrupt marker".into()),
            ..ScriptedSink::default()
        };
        let metrics = PodseqMetrics::new();
        let mut state = PollState::default();
        let submission = TrackedSubmission {
            nonce: 4,
            tx_bytes: sink.submission_bytes.clone(),
            tx_hash: B256::from([0x22; 32]),
            carrier_hash: None,
            deadline_ms: 1,
            deadline_height: 10,
            first_seen_height: 1,
        };

        let result = process_submission(&sink, &metrics, &mut state, &submission).await;

        assert!(result.is_err(), "store errors are local corruption: abort");
    }
}
