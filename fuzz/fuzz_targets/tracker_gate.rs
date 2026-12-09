//! Fuzzes the sequencer's force-inclusion settlement gate: `InboxTracker`'s
//! sync / inclusion-marking / `halt_check` decision core against an
//! independent model of the documented tracker protocol
//! (force-inclusion.md, sequencer responsibilities), over a persistent
//! marker store and a scripted Sui transport that can change state and
//! degrade between every read.
//!
//! The K1/K2 risk: the gate must refuse settlement whenever ANY pending
//! nonce is past its block deadline, and must never refuse a clear chain.
//! The block budget is chain-derived (the operator-adjustable inclusion
//! window applies immediately on narrowing), so deadline heights are NOT
//! monotonic in nonce order — a nonce tracked after a budget shrink can
//! carry an earlier deadline than one tracked before it. A gate that stops
//! at the first tracked nonce settles past a live deadline and leaves the
//! refusal to the contract's abort loop (~1M MIST per refused settle,
//! live-bench figure). Three passes over one persistent store drive
//! budget shifts, late inclusions, degraded window reads, pruned entries,
//! and double-include rejections across pass boundaries.
//!
//! The oracle restates the documented rules with its own loop: a sync first
//! refreshes the chain-derived budget (a successful read swaps it, any
//! transport failure keeps the previous one), then records untracked nonces
//! in `[included_count, next_nonce)` whose pending entry exists, anchoring
//! each deadline at the observation height plus the current budget; pruned
//! entries retry next pass. Inclusion is terminal: a second inclusion at a
//! different height is a rejection, at the same height a no-op, and an
//! untracked nonce is corruption. The halt verdict audits every submitted
//! nonce, naming the most overdue (smallest deadline, then lowest nonce).
//! A differential failure means implementation or documentation drifted: a
//! missed audit, a halt on a clear chain, a budget swap on a degraded
//! read, a lost inclusion, or a double-include recorded.
//!
//! Sensitivity was mutation-proven: reintroducing the first-nonce break in
//! `halt_check` crashes the corpus on the budget-shift seed; the audited
//! core passes it.
//!
//! No real time is involved: every deadline is a block height, the store
//! is a temp dir per input, and the transport is in-memory, so the harness
//! is deterministic and fast.

#![no_main]

use libfuzzer_sys::fuzz_target;
use podseq::inbox::{HaltCheck, InboxTracker, TrackedSubmission};
use podseq_sui::inbox::{
    effective_window_ms, pending_window_field_id, window_field_id, InboxError, InboxTransport,
    PendingWindow,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::task::{Poll as TaskPoll, Waker};
use sui_sdk_types::Address;

/// How many passes one input drives. Three covers a budget shift followed
/// by recovery: track under the wide window, narrow, then include through
/// the narrowed budget.
const PASSES: usize = 3;

/// Fixed object ids. The window dynamic-field ids are derived the way
/// production derives them; the derivation is crates/sui's tested surface,
/// not the decision core under test.
const INBOX_ID: Address = Address::new([0x11; 32]);
const PACKAGE_ID: Address = Address::new([0x77; 32]);

/// Block time the harness hands every tracker (ms); budgets derive from it.
const BLOCK_TIME_MS: u64 = 1_000;

/// The inclusion-window values a scripted override can carry. 120_000 is
/// the narrowing that produces the regression class (budget 120 blocks at
/// the 1 s block time), 600_000 the default window, 30_000 an aggressive
/// narrowing.
const OVERRIDES: [Option<u64>; 4] = [None, Some(120_000), Some(600_000), Some(30_000)];

/// Seeds for the tracker's block budget before the first window read.
const SEED_BUDGETS: [u64; 2] = [3, 600];

/// The transactions a pending entry carries: deterministic per nonce, so
/// both sides compute the same pool hash for inclusion matching.
fn tx_bytes(nonce: u64) -> Vec<u8> {
    vec![nonce as u8; 4]
}

// ---------- scripted transport ----------

/// BCS mirror of the inbox object (`Inbox { id, next_nonce, included_count,
/// last_settled_ts, pending: Table }` — UID/ID/Table flatten to fields).
fn inbox_bcs(next_nonce: u64, included_count: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0xaa; 32]); // id
    bytes.extend_from_slice(&next_nonce.to_le_bytes());
    bytes.extend_from_slice(&included_count.to_le_bytes());
    bytes.extend_from_slice(&1_000_000_u64.to_le_bytes()); // last_settled_ts
    bytes.extend_from_slice(&[0x22; 32]); // pending table id
    bytes.extend_from_slice(&(next_nonce - included_count).to_le_bytes()); // size
    bytes
}

/// BCS mirror of `Field<u64, inbox::PendingTx>`: id + name + value.
fn field_bcs(nonce: u64, tx: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0xbb; 32]); // id
    bytes.extend_from_slice(&nonce.to_le_bytes()); // name
    bytes.extend_from_slice(&(1_600_000_u64 + nonce).to_le_bytes()); // deadline_ms
    // BCS vector lengths are ULEB128; the scripted transactions are a few
    // bytes, so one byte carries the length.
    bytes.push(tx.len() as u8);
    bytes.extend_from_slice(tx);
    bytes
}

/// BCS mirror of the shared Clock: id + timestamp_ms.
fn clock_bcs(now_ms: u64) -> Vec<u8> {
    let mut bytes = vec![0u8; 32];
    bytes.extend_from_slice(&now_ms.to_le_bytes());
    bytes
}

/// BCS mirror of `Field<inbox::WindowKey, u64>` (unit key: id + value).
fn window_field_bcs(value: u64) -> Vec<u8> {
    let mut bytes = vec![0xee; 32];
    bytes.extend_from_slice(&value.to_le_bytes());
    bytes
}

/// BCS mirror of `Field<inbox::PendingWindowKey, inbox::PendingWindow>`.
fn staging_field_bcs(new_window_ms: u64, effective_at_ms: u64) -> Vec<u8> {
    let mut bytes = vec![0xef; 32];
    bytes.extend_from_slice(&new_window_ms.to_le_bytes());
    bytes.extend_from_slice(&effective_at_ms.to_le_bytes());
    bytes
}

/// What one pass's Sui reads answer. Every read can fail independently and
/// every piece of state can differ from the previous pass: that spread is
/// the point.
#[derive(Debug, Clone)]
struct PassScript {
    next_nonce: u64,
    included_count: u64,
    /// Entry present per nonce 0..=2 (the range `[ic, nn)` can name).
    entries: [bool; 3],
    inbox_ok: bool,
    clock_ok: bool,
    window_ok: bool,
    now_ms: u64,
    override_idx: usize,
    /// Staged widening: absent, elapsed, or unelapsed.
    staging: u8,
    sync_height: u64,
    /// Nonce txs the pass's block carries, and the block's height.
    block_mask: u8,
    block_height: u64,
    /// Receipt-guard inclusion: None or (nonce, height).
    inclusion: Option<(u64, u64)>,
    consult_height: u64,
}

fn decode_bit(cursor: &mut usize, data: &[u8]) -> bool {
    let byte = data[*cursor % data.len()];
    *cursor += 1;
    (byte >> (*cursor % 8)) & 1 == 1
}

fn decode_u8(cursor: &mut usize, data: &[u8], modulus: usize) -> u8 {
    let byte = data[*cursor % data.len()];
    *cursor += 1;
    (byte % modulus.max(1) as u8) as u8
}

fn decode_pass(cursor: &mut usize, data: &[u8]) -> PassScript {
    let next_nonce = u64::from(decode_u8(cursor, data, 3));
    let mut included_count = u64::from(decode_u8(cursor, data, 3));
    if included_count > next_nonce {
        included_count = next_nonce;
    }
    let entries = [
        decode_bit(cursor, data),
        decode_bit(cursor, data),
        decode_bit(cursor, data),
    ];
    let inbox_ok = decode_bit(cursor, data);
    let clock_ok = decode_bit(cursor, data);
    let window_ok = decode_bit(cursor, data);
    let now_ms = 900_000 + u64::from(decode_u8(cursor, data, 4)) * 100_000;
    let override_idx = usize::from(decode_u8(cursor, data, 4));
    let staging = decode_u8(cursor, data, 3);
    let sync_height = u64::from(decode_u8(cursor, data, 6)) * 10;
    let block_mask = decode_u8(cursor, data, 8);
    let block_height = u64::from(decode_u8(cursor, data, 6)) * 10 + 1;
    let inclusion_nonce = decode_u8(cursor, data, 4);
    let inclusion = if inclusion_nonce == 3 {
        None
    } else {
        Some((u64::from(inclusion_nonce), block_height + 1))
    };
    let consult_height = u64::from(decode_u8(cursor, data, 8)) * 10;
    PassScript {
        next_nonce,
        included_count,
        entries,
        inbox_ok,
        clock_ok,
        window_ok,
        now_ms,
        override_idx,
        staging,
        sync_height,
        block_mask,
        block_height,
        inclusion,
        consult_height,
    }
}

/// The scripted transport: objects and dynamic-field entries per pass, with
/// per-object failure flags (a read error, not a missing object — the
/// degraded-read rule keeps the budget only on transport failure, never on
/// an absent window field, which means the default window).
struct ScriptedTransport {
    objects: BTreeMap<Address, Vec<u8>>,
    fields: BTreeMap<u64, Vec<u8>>,
    fail_objects: BTreeSet<Address>,
}

fn build_transport(script: &PassScript) -> ScriptedTransport {
    let mut t = ScriptedTransport {
        objects: BTreeMap::new(),
        fields: BTreeMap::new(),
        fail_objects: BTreeSet::new(),
    };
    if script.inbox_ok {
        t.objects
            .insert(INBOX_ID, inbox_bcs(script.next_nonce, script.included_count));
    } else {
        t.fail_objects.insert(INBOX_ID);
    }
    let clock_id = podseq_sui::deadline::SUI_CLOCK_ID;
    if script.clock_ok {
        t.objects.insert(clock_id, clock_bcs(script.now_ms));
    } else {
        t.fail_objects.insert(clock_id);
    }
    let window_id = window_field_id(INBOX_ID, PACKAGE_ID);
    let override_present = OVERRIDES[script.override_idx].is_some();
    if override_present && script.window_ok {
        t.objects.insert(
            window_id,
            window_field_bcs(OVERRIDES[script.override_idx].unwrap_or_default()),
        );
    }
    if override_present && !script.window_ok {
        t.fail_objects.insert(window_id);
    }
    let staging_id = pending_window_field_id(INBOX_ID, PACKAGE_ID);
    let staging_present = script.staging != 0;
    if staging_present && script.window_ok {
        let value = match script.staging {
            1 => (1_800_000_u64, 900_000_u64),
            _ => (1_800_000_u64, 2_000_000_u64),
        };
        t.objects
            .insert(staging_id, staging_field_bcs(value.0, value.1));
    }
    if staging_present && !script.window_ok {
        t.fail_objects.insert(staging_id);
    }
    for (nonce, present) in script.entries.iter().enumerate() {
        if *present {
            t.fields
                .insert(nonce as u64, field_bcs(nonce as u64, &tx_bytes(nonce as u64)));
        }
    }
    t
}

impl InboxTransport for ScriptedTransport {
    fn object_contents<'a>(
        &'a self,
        id: &'a Address,
    ) -> podseq_sui::inbox::InboxFuture<'a, Result<Vec<u8>, InboxError>> {
        Box::pin(async move {
            if self.fail_objects.contains(id) {
                return Err(InboxError::Rpc(format!("read down: {id}")));
            }
            self.objects
                .get(id)
                .cloned()
                .ok_or_else(|| InboxError::NotFound(format!("no object {id}")))
        })
    }

    fn field_contents<'a>(
        &'a self,
        table: &'a Address,
        key: u64,
    ) -> podseq_sui::inbox::InboxFuture<'a, Result<Option<Vec<u8>>, InboxError>> {
        Box::pin(async move {
            let _ = table;
            Ok(self.fields.get(&key).cloned())
        })
    }
}

/// One tracker drives every pass, like one sequencer process drives many
/// syncs, so the pass scripts swap the transport's state in place instead of
/// rebuilding the tracker (which would re-seed the block budget — a shape
/// production only hits on restart, not per sync). The lock is resolved
/// synchronously and the answer cloned out: holding the guard across the
/// await would make the future !Send, which `InboxTransport` forbids.
struct LiveTransport(std::sync::Mutex<ScriptedTransport>);

impl InboxTransport for LiveTransport {
    fn object_contents<'a>(
        &'a self,
        id: &'a Address,
    ) -> podseq_sui::inbox::InboxFuture<'a, Result<Vec<u8>, InboxError>> {
        let result = {
            let inner = self.0.lock().expect("transport lock");
            if inner.fail_objects.contains(id) {
                Err(InboxError::Rpc(format!("read down: {id}")))
            } else {
                inner.objects.get(id).cloned().ok_or_else(|| {
                    InboxError::NotFound(format!("no object {id}"))
                })
            }
        };
        Box::pin(async move { result })
    }

    fn field_contents<'a>(
        &'a self,
        table: &'a Address,
        key: u64,
    ) -> podseq_sui::inbox::InboxFuture<'a, Result<Option<Vec<u8>>, InboxError>> {
        let result = {
            let inner = self.0.lock().expect("transport lock");
            let _ = table;
            inner.fields.get(&key).cloned()
        };
        Box::pin(async move { Ok(result) })
    }
}

// ---------- the oracle ----------

/// The oracle's record for one nonce, mirroring `NonceRecord`'s contract:
/// inclusion is terminal and carries exactly one height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OracleRecord {
    Submitted { deadline_height: u64 },
    Included { height: u64 },
}

/// The oracle's tracker state, persistent across passes like the store.
#[derive(Debug)]
struct Oracle {
    records: BTreeMap<u64, OracleRecord>,
    budget: u64,
}

impl Oracle {
    /// The documented window rule: with a package configured, a successful
    /// read (clock + window state) swaps the budget for
    /// `ceil(effective / block_time)`; any transport failure keeps the
    /// previous budget. An absent override or staging is not a failure —
    /// the default window applies.
    fn refresh_window(&mut self, script: &PassScript, window_package: bool) {
        if !window_package {
            return;
        }
        if !script.clock_ok {
            return;
        }
        let override_ms = OVERRIDES[script.override_idx];
        let window_read_ok = script.window_ok || (override_ms.is_none() && script.staging == 0);
        if !window_read_ok {
            return;
        }
        let staging_view = match script.staging {
            1 => Some(PendingWindow {
                new_window_ms: 1_800_000,
                effective_at_ms: 900_000,
            }),
            2 => Some(PendingWindow {
                new_window_ms: 1_800_000,
                effective_at_ms: 2_000_000,
            }),
            _ => None,
        };
        let effective = effective_window_ms(override_ms, staging_view.as_ref(), script.now_ms);
        self.budget = effective.div_ceil(BLOCK_TIME_MS);
    }

    /// The documented sync: track untracked nonces in `[ic, nn)` whose
    /// pending entry exists, anchoring the deadline at the observation
    /// height plus the current budget. Pruned entries retry next pass.
    /// Returns None when the inbox read itself failed (no tracking, no
    /// state change — production errors before touching the store).
    fn sync(&mut self, script: &PassScript, window_package: bool) -> Option<Vec<u64>> {
        if !script.inbox_ok {
            return None;
        }
        self.refresh_window(script, window_package);
        let mut fresh = Vec::new();
        for nonce in script.included_count..script.next_nonce {
            if self.records.contains_key(&nonce) {
                continue;
            }
            if !script
                .entries
                .get(nonce as usize)
                .copied()
                .unwrap_or(false)
            {
                continue;
            }
            let deadline_height = script.sync_height + self.budget;
            self.records
                .insert(nonce, OracleRecord::Submitted { deadline_height });
            fresh.push(nonce);
        }
        Some(fresh)
    }

    /// The documented inclusion rule from a block: submitted → included at
    /// the height; already included at the same height a no-op, at a
    /// different height a rejection (a double-include). Returns Err(true)
    /// when production must error.
    fn observe_transactions(&mut self, height: u64, mask: u8) -> Result<Vec<u64>, bool> {
        let mut marked = Vec::new();
        for nonce in 0..3u64 {
            if u64::from(mask) & (1 << nonce) == 0 {
                continue;
            }
            match self.records.get(&nonce) {
                None => continue,
                Some(OracleRecord::Submitted { .. }) => {
                    self.records.insert(nonce, OracleRecord::Included { height });
                    marked.push(nonce);
                }
                Some(OracleRecord::Included { height: existing }) if *existing == height => {}
                Some(_) => return Err(true),
            }
        }
        Ok(marked)
    }

    fn observe_inclusion(&mut self, nonce: u64, height: u64) -> Result<(), bool> {
        match self.records.get(&nonce) {
            Some(OracleRecord::Included { height: existing }) if *existing == height => Ok(()),
            Some(OracleRecord::Included { height: existing }) => Err(*existing != height),
            Some(OracleRecord::Submitted { .. }) => {
                self.records
                    .insert(nonce, OracleRecord::Included { height });
                Ok(())
            }
            None => Err(true),
        }
    }

    /// The documented gate: refuse when ANY submitted nonce is past its
    /// block deadline, naming the most overdue (smallest deadline, then the
    /// lowest nonce).
    fn halt_check(&self, next_height: u64) -> HaltCheck {
        let mut overdue: Option<(u64, u64)> = None;
        for (nonce, record) in &self.records {
            let OracleRecord::Submitted { deadline_height } = record else {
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
        match overdue {
            Some((nonce, deadline_height)) => HaltCheck::Halt {
                nonce,
                deadline_height,
                next_height,
            },
            None => HaltCheck::Clear,
        }
    }

    fn settle_cursor(&self) -> u64 {
        self.records
            .values()
            .filter(|r| matches!(r, OracleRecord::Included { .. }))
            .count() as u64
    }

    fn pending(&self) -> Vec<u64> {
        self.records
            .iter()
            .filter(|(_, r)| matches!(r, OracleRecord::Submitted { .. }))
            .map(|(n, _)| *n)
            .collect()
    }
}

// ---------- harness plumbing ----------

/// Fresh store dir per input (the marker store persists across passes; the
/// dir does not outlive the input).
fn store_dir() -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "podseq-tracker-gate-fuzz-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

/// Single-threaded executor for the tracker's async calls (std only; the
/// scripted transport never pends).
fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    let mut fut = Box::pin(fut);
    let waker = Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    loop {
        match fut.as_mut().poll(&mut cx) {
            TaskPoll::Ready(v) => return v,
            TaskPoll::Pending => panic!("scripted transport never pends"),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let mut cursor = 0usize;
    let seed_budget = SEED_BUDGETS[usize::from(decode_u8(&mut cursor, data, 2))];
    let window_package = decode_bit(&mut cursor, data);
    let dir = store_dir();
    let mut oracle = Oracle {
        records: BTreeMap::new(),
        budget: seed_budget,
    };
    let transport = Arc::new(LiveTransport(std::sync::Mutex::new(ScriptedTransport {
        objects: BTreeMap::new(),
        fields: BTreeMap::new(),
        fail_objects: BTreeSet::new(),
    })));
    let tracker = InboxTracker::new(
        Arc::clone(&transport) as Arc<dyn InboxTransport>,
        INBOX_ID,
        podseq::store::InboxStore::new(&dir),
        seed_budget,
        BLOCK_TIME_MS,
        window_package.then_some(PACKAGE_ID),
    );

    for pass in 0..PASSES {
        let script = decode_pass(&mut cursor, data);
        *transport
            .0
            .lock()
            .expect("transport lock") = build_transport(&script);

        // Sync: fresh submissions match, and a failed inbox read tracks
        // nothing (production errors before touching the store).
        let synced = block_on(tracker.sync(script.sync_height));
        let expect_sync = oracle.sync(&script, window_package);
        let fresh: Vec<TrackedSubmission> = match (synced, expect_sync) {
            (Ok(fresh), Some(want)) => {
                let nonces: Vec<u64> = fresh.iter().map(|s| s.nonce).collect();
                assert_eq!(nonces, want, "pass {pass}: sync tracked the wrong nonces");
                fresh
            }
            (Err(_), None) => {
                // The oracle skipped the pass; nothing else to compare.
                continue;
            }
            (got, want) => panic!(
                "pass {pass}: inbox-read failure disagreement: node {got:?}, oracle {want:?}"
            ),
        };

        // Every tracked submission anchors at the oracle's budget for its
        // nonce (the budget the last successful window read installed).
        for submission in &fresh {
            let OracleRecord::Submitted { deadline_height } = oracle.records[&submission.nonce]
            else {
                unreachable!("just tracked");
            };
            assert_eq!(
                submission.deadline_height, deadline_height,
                "pass {pass}: nonce {} anchored at the wrong budget",
                submission.nonce
            );
        }

        // Inclusion from the block: marked list and errors match.
        let block_txs: Vec<alloy_primitives::Bytes> = (0..3u64)
            .filter(|n| (u64::from(script.block_mask) >> n) & 1 == 1)
            .map(|n| alloy_primitives::Bytes::from(tx_bytes(n)))
            .collect();
        let marked = tracker.observe_transactions(script.block_height, &block_txs);
        let expect_marked = oracle.observe_transactions(script.block_height, script.block_mask);
        match (&marked, &expect_marked) {
            (Ok(got), Ok(want)) => {
                assert_eq!(got, want, "pass {pass}: wrong nonces marked included")
            }
            (Err(_), Err(_)) => {}
            (got, want) => panic!(
                "pass {pass}: double-include disagreement: node {got:?}, oracle {want:?}"
            ),
        }

        // Receipt-guard inclusion: errors match (untracked = corruption,
        // second height = rejection, same height = no-op).
        if let Some((nonce, height)) = script.inclusion {
            let got = tracker.observe_inclusion(nonce, height);
            let want = oracle.observe_inclusion(nonce, height);
            assert_eq!(
                got.is_ok(),
                want.is_ok(),
                "pass {pass}: inclusion mark disagreement at nonce {nonce}"
            );
        }

        // The gate verdict, cursor, and pending set mirror the oracle.
        assert_eq!(
            tracker.halt_check(script.consult_height).unwrap(),
            oracle.halt_check(script.consult_height),
            "pass {pass}: gate verdict diverged at height {}",
            script.consult_height
        );
        assert_eq!(
            tracker.settle_cursor().unwrap(),
            oracle.settle_cursor(),
            "pass {pass}: inclusion cursor diverged"
        );
        let pending: Vec<u64> = tracker
            .pending_submissions()
            .unwrap()
            .iter()
            .map(|s| s.nonce)
            .collect();
        assert_eq!(pending, oracle.pending(), "pass {pass}: pending set diverged");
    }

    let _ = std::fs::remove_dir_all(&dir);
});
