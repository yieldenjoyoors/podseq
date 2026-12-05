//! Fuzzes the full-node deadline read protocol: `DeadlineMonitor::status`
//! against an independent model of the documented confirmation loop, over
//! scripted chain states that race between every read.
//!
//! The K3 partition risk is a false halt: a settle landing between the
//! monitor's round trips must never flip a verdict. The harness serves a
//! fresh adversarial chain state on every transport read (snapshot reads,
//! field reads, and confirmation reads all advance the script), and the
//! oracle replays the documented protocol — classify, confirm only halted
//! verdicts on cursor+witness, three attempts, else `InconsistentSnapshot` —
//! with its own loop. A differential failure means implementation or
//! documentation drifted: wrong fields compared, a confirm on a non-halted
//! verdict, a wrong attempt bound, or an unconfirmed halt asserted.

#![no_main]

use libfuzzer_sys::fuzz_target;
use podseq_sui::deadline::{DeadlineError, DeadlineMonitor, DeadlineStatus, SUI_CLOCK_ID};
use podseq_sui::inbox::{InboxError, InboxFuture, InboxStatus, InboxTransport, PendingTx};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use sui_sdk_types::Address;

/// One observed chain state, as a full node could read it at one instant.
///
/// `d0`/`d1` are the pending deadlines at `included_count` and
/// `included_count + 1` (`has0`/`has1`: the entries exist). Two entries are
/// enough to express the between-reads transition classes: a settle prunes
/// the cursor entry and exposes the next one; a submit only moves
/// `next_nonce`.
#[derive(Debug, Clone, Copy)]
struct ChainState {
    next_nonce: u64,
    included_count: u64,
    last_settled_ts: u64,
    has0: bool,
    d0: u64,
    has1: bool,
    d1: u64,
}

impl ChainState {
    /// The oldest pending entry at `cursor`, as the dynamic-field read at
    /// `cursor` returns it: the state's own cursor entry, the next one after
    /// a one-step advance, nothing further.
    fn entry_at(&self, cursor: u64) -> Option<u64> {
        let off = cursor.wrapping_sub(self.included_count);
        match off {
            0 if self.has0 && cursor < self.next_nonce => Some(self.d0),
            1 if self.has1 && cursor < self.next_nonce => Some(self.d1),
            _ => None,
        }
    }

    /// Hand-rolled BCS of `Inbox { id: UID, next_nonce: u64, included_count:
    /// u64, last_settled_ts: u64, pending: Table { id: UID, size } }` —
    /// fields concatenated, the layout `parse_inbox_status` mirrors.
    fn inbox_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(96);
        b.extend_from_slice(&[0x11; 32]);
        b.extend_from_slice(&self.next_nonce.to_le_bytes());
        b.extend_from_slice(&self.included_count.to_le_bytes());
        b.extend_from_slice(&self.last_settled_ts.to_le_bytes());
        b.extend_from_slice(&[0x22; 32]);
        let size = u64::from(self.has0) + u64::from(self.has1);
        b.extend_from_slice(&size.to_le_bytes());
        b
    }
}

/// Hand-rolled BCS of `sui::clock::Clock { id: UID, timestamp_ms: u64 }`.
fn clock_bytes(ts: u64) -> Vec<u8> {
    let mut b = Vec::with_capacity(40);
    b.extend_from_slice(&[0x33; 32]);
    b.extend_from_slice(&ts.to_le_bytes());
    b
}

/// Hand-rolled BCS of `Field<u64, PendingTx>` for the entry at `cursor`
/// (`Vec<u8>` length prefixes are ULEB128; four tx bytes fit one byte).
fn field_bytes(cursor: u64, deadline_ms: u64) -> Vec<u8> {
    let mut b = Vec::with_capacity(56);
    b.extend_from_slice(&[0xbb; 32]);
    b.extend_from_slice(&cursor.to_le_bytes());
    b.extend_from_slice(&deadline_ms.to_le_bytes());
    b.push(4);
    b.extend_from_slice(&[0xaa; 4]);
    b
}

/// A u64 biased toward the boundary classes the protocol compares against:
/// zero, max, split halves, parity flips.
fn pick(raw: u64) -> u64 {
    match raw % 6 {
        0 => 0,
        1 => u64::MAX,
        2 => raw / 2,
        3 => raw | 1,
        4 => raw & !1,
        _ => raw,
    }
}

/// A timestamp clustered around `clock` so the expiry boundary
/// (`clock > deadline + margin`) is hit constantly; every seventh value
/// stays raw so far-past and far-future timestamps also occur.
fn stamp_near(raw: u64, clock: u64) -> u64 {
    if raw % 7 == 0 {
        return raw;
    }
    clock.wrapping_add(raw % 5_000_000).wrapping_sub(2_500_000)
}

/// Bounds-safe LE read: missing bytes are zero.
fn u64_at(data: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    for (k, slot) in b.iter_mut().enumerate() {
        if off + k < data.len() {
            *slot = data[off + k];
        }
    }
    u64::from_le_bytes(b)
}

/// Decodes one 41-byte state record at `off`: five LE u64s (cursor, cursor
/// delta, witness, two deadlines) plus a flag byte (bit0 `has0`, bit1
/// `has1`).
fn state_at(data: &[u8], off: usize, clock: u64) -> ChainState {
    let included_count = u64_at(data, off) & 0xF;
    let next_nonce = included_count + u64_at(data, off + 8) % 3;
    let flags = if off + 40 < data.len() {
        data[off + 40]
    } else {
        0
    };
    ChainState {
        next_nonce,
        included_count,
        last_settled_ts: stamp_near(u64_at(data, off + 16), clock),
        has0: flags & 1 != 0,
        d0: stamp_near(u64_at(data, off + 24), clock),
        has1: flags & 2 != 0,
        d1: stamp_near(u64_at(data, off + 32), clock),
    }
}

/// The scripted chain: one state per transport read, repeating the last
/// state once the script runs dry (the chain quiesces). The transport and
/// the oracle each hold a cursor and advance it per call, so both observe
/// the identical state sequence.
struct Script {
    clock: u64,
    margin: u64,
    states: Vec<ChainState>,
    transport_cursor: Mutex<usize>,
    model_cursor: Mutex<usize>,
    reads: Mutex<ReadLog>,
}

#[derive(Default)]
struct ReadLog {
    inbox_reads: usize,
    field_reads: usize,
}

impl Script {
    fn advance(&self, which: &Mutex<usize>) -> ChainState {
        let mut pos = which.lock().unwrap();
        let s = self.states[pos.min(self.states.len() - 1)];
        *pos += 1;
        s
    }
}

/// Serves the script through the real `InboxTransport` seam, so the monitor
/// under test runs its production read/parse path.
struct ScriptedTransport {
    script: Arc<Script>,
}

impl InboxTransport for ScriptedTransport {
    fn object_contents<'a>(
        &'a self,
        id: &'a Address,
    ) -> InboxFuture<'a, Result<Vec<u8>, InboxError>> {
        Box::pin(async move {
            if *id == SUI_CLOCK_ID {
                return Ok(clock_bytes(self.script.clock));
            }
            self.script.reads.lock().unwrap().inbox_reads += 1;
            let state = self.script.advance(&self.script.transport_cursor);
            Ok(state.inbox_bytes())
        })
    }

    fn field_contents<'a>(
        &'a self,
        _table: &'a Address,
        key: u64,
    ) -> InboxFuture<'a, Result<Option<Vec<u8>>, InboxError>> {
        Box::pin(async move {
            self.script.reads.lock().unwrap().field_reads += 1;
            // The field read lands one script step after the inbox read; the
            // entry lookup uses the state served NOW at the requested cursor.
            let state = self.script.advance(&self.script.transport_cursor);
            Ok(state
                .entry_at(key)
                .map(|deadline| field_bytes(key, deadline)))
        })
    }
}

/// The oracle: the documented protocol restated with its own loop and
/// cursor into the same script. `None` is `InconsistentSnapshot` —
/// unconfirmed, never a halt.
fn model_status(script: &Script) -> Option<DeadlineStatus> {
    for _ in 0..3 {
        // Snapshot: the inbox read, then the oldest-entry read one step
        // later (the state the field call observes).
        let inbox = script.advance(&script.model_cursor);
        let field_state = script.advance(&script.model_cursor);
        let oldest = field_state
            .entry_at(inbox.included_count)
            .map(|deadline_ms| PendingTx {
                deadline_ms,
                tx_bytes: Vec::new(),
            });
        let status = {
            let inbox_status = InboxStatus {
                next_nonce: inbox.next_nonce,
                included_count: inbox.included_count,
                last_settled_ts: inbox.last_settled_ts,
                pending_table_uid: Address::new([0x22; 32]),
            };
            podseq_sui::deadline::classify(
                script.clock,
                script.margin,
                &inbox_status,
                oldest.as_ref(),
            )
        };
        if !status.is_halted() {
            return Some(status);
        }
        // Confirm only the settle cursor and witness — a racing submit moves
        // `next_nonce` alone and cannot invalidate a verdict.
        let confirm = script.advance(&script.model_cursor);
        if confirm.included_count == inbox.included_count
            && confirm.last_settled_ts == inbox.last_settled_ts
        {
            return Some(status);
        }
    }
    None
}

/// Single-threaded executor for the leaf-read futures (std only; a noop
/// waker suffices — the transport futures never actually park).
fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = Box::pin(fut);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(v) => return v,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    // Header: margin, clock. Then 41-byte states — up to nine, the maximum
    // the protocol consumes (three rounds of snapshot pair + confirmation).
    if data.len() < 16 + 41 {
        return;
    }
    let margin = pick(u64_at(data, 0)) % 10_000;
    let clock = pick(u64_at(data, 8));
    let mut states = Vec::new();
    let mut off = 16usize;
    while off + 41 <= data.len() && states.len() < 9 {
        states.push(state_at(data, off, clock));
        off += 41;
    }
    let script = Arc::new(Script {
        clock,
        margin,
        states,
        transport_cursor: Mutex::new(0),
        model_cursor: Mutex::new(0),
        reads: Mutex::new(ReadLog::default()),
    });

    let monitor = DeadlineMonitor::new(
        ScriptedTransport {
            script: script.clone(),
        },
        Address::new([0x11; 32]),
        script.margin,
    );
    let observed = block_on(monitor.status());

    let expected = model_status(&script);
    match (&observed, &expected) {
        // Both agree the snapshot never stabilized.
        (Err(DeadlineError::InconsistentSnapshot { .. }), None) => {}
        // The harness only serves bytes it just encoded; a parse error would
        // mean the hand-rolled BCS drifted from the parsers' layout.
        (Err(DeadlineError::Inbox(_)), _) => {
            panic!("monitor rejected harness-encoded BCS: {observed:?}");
        }
        (Err(other), _) => panic!("unexpected monitor error: {other:?}"),
        (Ok(obs), exp) => {
            assert_eq!(
                Some(obs),
                exp.as_ref(),
                "differential failure: monitor {obs:?} vs documented protocol {:?}",
                exp
            );
        }
    }

    // Call-shape invariants straight off the transport log: a snapshot reads
    // the inbox before its field read, and a halt/violation verdict always
    // rode at least one extra inbox read (the confirmation).
    let log = script.reads.lock().unwrap();
    assert!(
        log.inbox_reads >= log.field_reads,
        "every snapshot reads the inbox before the field"
    );
    if let Ok(status) = &observed {
        if status.is_halted() {
            assert!(
                log.inbox_reads > log.field_reads,
                "a halt verdict must be confirmed by a fresh inbox read"
            );
        }
    }
});
