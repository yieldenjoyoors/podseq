//! Fuzzes the full-node applied-block integrity gate: `IntegrityGate`
//! (precheck + admit) against an independent model of the documented rules
//! (contract.md, "Block integrity"): (1) the payload must agree with the
//! header the sequencer signed — parent hash, height, timestamp; (2) a
//! block above the node's head must chain onto it, so a wrong parent or a
//! skipped height rejects; (3) Reth's verdict must be VALID with the
//! validated hash equal to the payload's own block hash. The head advances
//! only on a pass, to exactly the payload's claimed block hash at the
//! header's height.
//!
//! The K3 risk is a lying source: a p2p peer or Walrus aggregator pairing a
//! real signed header with swapped data, or an engine verdict that does not
//! actually bind the executed post-state to the signed root, must never
//! move the head. Each input drives up to eight events — header, payload,
//! and engine status per event, with heights biased around the current
//! head so the chain classes (exact child, skipped height, at-head
//! re-apply, below-head) are reachable in a handful of mutations. The
//! oracle restates the three rules with its own loop and compares the
//! outcome and the head cursor after every event. A differential failure
//! means implementation or documentation drifted: a binding field ignored,
//! a gap accepted onto the optimistic chain, a VALID verdict trusted
//! without the validated-hash binding, or the head moving on a rejection.
//!
//! Sensitivity was mutation-proven: dropping the validated-hash binding in
//! `execution_verdict` and dropping the timestamp binding in
//! `bind_payload_to_header` both crash the corpus; the clean core passes
//! it.

#![no_main]

use alloy_primitives::{Address, B256, U256};
use alloy_rpc_types_engine::{
    ExecutionPayloadV1, ExecutionPayloadV2, ExecutionPayloadV3, PayloadStatus, PayloadStatusEnum,
};
use libfuzzer_sys::fuzz_target;
use podseq::full_node::{ApplyOutcome, BlockRejection, IntegrityGate};
use podseq_core::Header;

/// How many block events one input drives. Eight is enough for chains that
/// apply, reject, and re-apply across several head positions.
const MAX_EVENTS: usize = 8;

/// Fixed-width record per event, little-endian, zero-filled when the input
/// runs short. Field order is the decoder's contract with the seed
/// generator: 0 parent_sel, 1 height_kind, 2-9 height_raw, 10 ts_kind,
/// 11-18 ts_base, 19 payload_parent_sel, 20 number_kind, 21 ts_kind,
/// 22 block_hash_sel, 23 status_kind, 24 lvh_kind, 25 lvh_sel,
/// 26 state_root_sel.
const EVENT_BYTES: usize = 27;

/// One scripted block event: the signed header, the payload a source
/// served next to it, and the engine's verdict.
struct Event {
    header: Header,
    payload: ExecutionPayloadV3,
    status: PayloadStatus,
}

fn u64_at(data: &[u8], off: usize) -> u64 {
    let mut raw = [0u8; 8];
    let end = (off + 8).min(data.len());
    if off < data.len() {
        raw[..end - off].copy_from_slice(&data[off..end]);
    }
    u64::from_le_bytes(raw)
}

fn u8_at(data: &[u8], off: usize) -> u8 {
    data.get(off).copied().unwrap_or(0)
}

/// A hash picked by one selector byte — `0` stays the zero hash, so the
/// boundary classes (zero vs named hash) are one mutation apart.
fn hash_at(data: &[u8], off: usize) -> B256 {
    B256::new([u8_at(data, off); 32])
}

/// Heights biased around `base` so the chain classes — equal, exact child,
/// skipped height, below head — dominate the input space.
fn height_near(base: u64, kind: u8, raw: u64) -> u64 {
    match kind % 6 {
        0 => base,
        1 => base.saturating_add(1),
        2 => base.saturating_add(2),
        3 => base.saturating_sub(1),
        4 => base.saturating_sub(2),
        _ => raw,
    }
}

/// Timestamps biased around `base`: equal (binding passes) plus the
/// off-by-one classes the binding compares.
fn ts_near(base: u64, kind: u8, raw: u64) -> u64 {
    match kind % 4 {
        0 => base,
        1 => base.saturating_add(1),
        2 => base.saturating_sub(1),
        _ => raw,
    }
}

/// Decodes one event from `data[off..off + EVENT_BYTES]`. Heights and
/// timestamps synthesize around the *current* head cursor (`head`) so the
/// chain classes stay reachable as the chain advances; the oracle consumes
/// the decoded values, never the biasing.
fn decode_event(data: &[u8], off: usize, head: (B256, u64)) -> Event {
    let b = |i: usize| u8_at(data, off + i);
    let q = |i: usize| u64_at(data, off + i);
    let h = |i: usize| hash_at(data, off + i);

    let h_height = height_near(head.1, b(1), q(2));
    let h_ts_base = q(11);
    let h_ts = ts_near(h_ts_base, b(10), h_ts_base);
    let header = Header {
        height: h_height,
        parent_hash: *h(0).as_ref(),
        state_root: *h(26).as_ref(),
        timestamp: h_ts,
        signer_pubkey: None,
    };

    let p_number = height_near(h_height, b(20), q(2));
    let p_ts = match b(21) % 4 {
        0 => h_ts,
        1 => h_ts.saturating_add(1),
        2 => h_ts.saturating_sub(1),
        _ => h_ts_base,
    };
    let payload = ExecutionPayloadV3 {
        payload_inner: ExecutionPayloadV2 {
            payload_inner: ExecutionPayloadV1 {
                parent_hash: h(19),
                fee_recipient: Address::ZERO,
                state_root: h(26),
                receipts_root: B256::ZERO,
                logs_bloom: Default::default(),
                prev_randao: B256::ZERO,
                block_number: p_number,
                gas_limit: 30_000_000,
                gas_used: 0,
                timestamp: p_ts,
                extra_data: Default::default(),
                base_fee_per_gas: U256::from(7),
                block_hash: h(22),
                transactions: vec![],
            },
            withdrawals: vec![],
        },
        blob_gas_used: 0,
        excess_blob_gas: 0,
    };

    let status = match b(23) % 4 {
        0 => PayloadStatus {
            status: PayloadStatusEnum::Valid,
            latest_valid_hash: match b(24) % 3 {
                0 => None,
                1 => Some(h(25)),
                _ => Some(payload.payload_inner.payload_inner.block_hash),
            },
        },
        1 => PayloadStatus {
            status: PayloadStatusEnum::Syncing,
            latest_valid_hash: None,
        },
        2 => PayloadStatus {
            status: PayloadStatusEnum::Accepted,
            latest_valid_hash: None,
        },
        _ => PayloadStatus {
            status: PayloadStatusEnum::Invalid {
                validation_error: format!("invalid-{}", b(25)),
            },
            latest_valid_hash: None,
        },
    };

    Event {
        header,
        payload,
        status,
    }
}

/// The oracle: the documented rules restated with their own comparisons.
/// The binding half mirrors production's field set; the chain half must
/// never fire at or below the head (the equivocation re-apply path is the
/// verdict's to adjudicate).
#[derive(Debug, PartialEq, Eq)]
enum Expected {
    Applied,
    HeaderBinding,
    ParentMismatch { expected: B256, actual: B256 },
    Syncing,
    Invalid { detail: String },
    HashMismatch { validated: B256, claimed: B256 },
}

fn oracle(head: (B256, u64), ev: &Event) -> Expected {
    let inner = &ev.payload.payload_inner.payload_inner;
    if inner.parent_hash != B256::from(ev.header.parent_hash)
        || inner.block_number != ev.header.height
        || inner.timestamp != ev.header.timestamp
    {
        return Expected::HeaderBinding;
    }
    let header_parent: [u8; 32] = head.0.into();
    let child = head.1.checked_add(1);
    if ev.header.height > head.1
        && (Some(ev.header.height) != child || ev.header.parent_hash != header_parent)
    {
        return Expected::ParentMismatch {
            expected: head.0,
            actual: B256::from(ev.header.parent_hash),
        };
    }
    match &ev.status.status {
        PayloadStatusEnum::Valid => {}
        PayloadStatusEnum::Syncing | PayloadStatusEnum::Accepted => return Expected::Syncing,
        PayloadStatusEnum::Invalid { validation_error } => {
            return Expected::Invalid {
                detail: validation_error.clone(),
            }
        }
    }
    let claimed = inner.block_hash;
    if ev.status.latest_valid_hash != Some(claimed) {
        return Expected::HashMismatch {
            validated: ev.status.latest_valid_hash.unwrap_or_default(),
            claimed,
        };
    }
    Expected::Applied
}

fn check_event(gate: &mut IntegrityGate, ev: &Event, head: &mut (B256, u64)) {
    let expect = oracle(*head, ev);
    // The production flow: precheck before any engine call, admit around
    // it. A precheck rejection means the engine is never called.
    if let Some(rejection) = gate.precheck(&ev.header, &ev.payload) {
        assert_eq!(
            gate.position(),
            *head,
            "a precheck rejection moved the head (event header height {})",
            ev.header.height
        );
        match rejection {
            BlockRejection::HeaderBinding { .. } => {
                // The diagnostic string is production's own; the protocol
                // fact is the variant.
                assert_eq!(
                    expect,
                    Expected::HeaderBinding,
                    "rejection {:?} against expectation {expect:?}",
                    rejection
                );
            }
            BlockRejection::ParentMismatch { expected, actual } => {
                assert_eq!(
                    Some(Expected::ParentMismatch { expected, actual }),
                    Some(expect),
                    "chain rejection drifted from the documented rule"
                );
            }
            other => panic!(
                "precheck produced {:?}, which is a verdict-phase decision",
                other
            ),
        }
        return;
    }

    let outcome = gate.admit(&ev.header, &ev.payload, &ev.status);
    let claimed = ev.payload.payload_inner.payload_inner.block_hash;
    match (&expect, &outcome) {
        (Expected::Applied, ApplyOutcome::Applied) => {
            *head = (claimed, ev.header.height);
            assert_eq!(
                gate.position(),
                *head,
                "an applied block did not advance the head to the payload's claimed hash at the header's height"
            );
        }
        (Expected::Syncing, ApplyOutcome::Rejected(BlockRejection::Syncing)) => {}
        (
            Expected::Invalid { detail },
            ApplyOutcome::Rejected(BlockRejection::Invalid {
                detail: prod_detail,
            }),
        ) => {
            assert_eq!(
                prod_detail, detail,
                "the engine's validation error must reach the rejection verbatim"
            );
        }
        (
            Expected::HashMismatch { validated, claimed: c },
            ApplyOutcome::Rejected(BlockRejection::ValidatedHashMismatch {
                validated: prod_validated,
                claimed: prod_claimed,
            }),
        ) => {
            assert_eq!(
                (*prod_validated, *prod_claimed),
                (*validated, *c),
                "validated-hash binding drifted from the documented rule"
            );
        }
        (_, other) => panic!(
            "outcome {other:?} against expectation {expect:?} (header height {}, claimed {claimed})",
            ev.header.height
        ),
    }
    assert_eq!(
        gate.position(),
        *head,
        "a rejected block moved the head (event header height {})",
        ev.header.height
    );
}

fuzz_target!(|data: &[u8]| {
    let mut gate = IntegrityGate::new(B256::new([0x11; 32]), 4);
    let mut head = (B256::new([0x11; 32]), 4u64);
    let mut off = 0usize;
    for _ in 0..MAX_EVENTS {
        check_event(&mut gate, &decode_event(data, off, head), &mut head);
        off += EVENT_BYTES;
    }
});
