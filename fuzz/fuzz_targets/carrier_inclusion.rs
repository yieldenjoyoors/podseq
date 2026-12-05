//! Fuzzes the force-inclusion inclusion decision core: `process_submission`
//! against an independent model of the documented carrier ladder, over
//! scripted L2 responses that can fail every operation independently.
//!
//! The K2 risk is crash-unsafe inclusion: a carrier hash that is not durable
//! before the carrier enters the pool loses the receipt a crash must watch;
//! a carrier re-signed while in flight is rejected as "already known"; an
//! inclusion marker recorded twice forks the record. The harness runs three
//! passes per input over a persistent scripted store, so a carrier refused by
//! the pool in one pass (hash kept) meets a `Lost` verdict in the next and
//! must re-sign exactly once. The oracle replays the documented ladder —
//! guard raw, guard carrier (mined / in-flight / lost), submit raw, carry
//! only on a deterministic pool rejection, persist before pool, count the
//! carrier's own outcome — with its own loop, and compares the observed call
//! sequence, store state, abort behavior, and counters per pass. A
//! differential failure means implementation or documentation drifted: a
//! persist after a pool call, a resign on an in-flight carrier, a carry on a
//! transport failure (the call may still be in flight), or a lost entry
//! marked included.
//!
//! Sensitivity was mutation-proven: moving the persist after the pool call
//! and carrying on transport failures both crash the corpus; the clean core
//! passes it.

#![no_main]

use alloy_primitives::B256;
use libfuzzer_sys::fuzz_target;
use podseq::bridge::RawSubmitError;
use podseq::inbox::{
    process_submission, PollState, SinkFuture, SubmissionLedger, SubmissionSink, TrackedSubmission,
    TrackerError,
};
use podseq::metrics::PodseqMetrics;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

/// How many passes one input drives. Three is enough for every recovery
/// transition: submit -> carry, carry refused -> lost -> re-sign, in-flight
/// wait standing across passes.
const PASSES: usize = 3;

const NONCE: u64 = 1;
const RAW_BYTES: &[u8] = &[1, 2, 3, 4];
const RAW_HASH: B256 = B256::new([0x22; 32]);
const SIGNED_CARRIER_HASH: B256 = B256::new([0xaa; 32]);
const CARRIER_BYTES: &[u8] = &[0xc0, 0xff, 0xee];

/// One pass's scripted L2 answers. Every operation can fail independently,
/// which is the point: the ladder must stay correct under any combination.
#[derive(Debug, Clone, Copy)]
enum Receipt {
    Mined,
    Unknown,
    Error,
}

#[derive(Debug, Clone, Copy)]
enum Pool {
    Accepted,
    Rejected,
    Transport,
}

#[derive(Debug, Clone, Copy)]
struct PassScript {
    raw_receipt: Receipt,
    carrier_receipt: Receipt,
    carrier_known: Result<bool, ()>,
    raw_submit: Pool,
    carrier_submit: Pool,
    sign: Result<(), ()>,
    persist: Result<(), ()>,
    observe: Result<(), ()>,
}

fn decode_receipt(b: u8) -> Receipt {
    match b % 3 {
        0 => Receipt::Mined,
        1 => Receipt::Unknown,
        _ => Receipt::Error,
    }
}

fn decode_pool(b: u8) -> Pool {
    match b % 3 {
        0 => Pool::Accepted,
        1 => Pool::Rejected,
        _ => Pool::Transport,
    }
}

/// The harness's store, persistent across passes like the real marker store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ScriptStore {
    carrier_hash: Option<B256>,
    included: bool,
}

/// All passes' scripts plus the fixed configuration bits. `pass_index` is
/// harness state (which pass is running), kept out of the captured script.
struct Script {
    carrier_configured: bool,
    passes: [PassScript; PASSES],
}

/// Scripted [`SubmissionSink`] with a per-pass call log. Error values are
/// permissive strings: the decision core only ever formats them.
struct ScriptedSink {
    script: Arc<Script>,
    pass_index: Mutex<usize>,
    store: Arc<Mutex<ScriptStore>>,
    metrics: Arc<PodseqMetrics>,
    log: Arc<Mutex<Vec<&'static str>>>,
}

impl ScriptedSink {
    fn pass(&self) -> PassScript {
        let i = *self.pass_index.lock().unwrap();
        self.script.passes[i.min(PASSES - 1)]
    }
}

impl SubmissionSink for ScriptedSink {
    fn receipt_height(&self, hash: B256) -> SinkFuture<'_, anyhow::Result<Option<u64>>> {
        let is_raw = hash == RAW_HASH;
        self.log.lock().unwrap().push(if is_raw {
            "RawReceipt"
        } else {
            "CarrierReceipt"
        });
        let answer = if is_raw {
            self.pass().raw_receipt
        } else {
            self.pass().carrier_receipt
        };
        Box::pin(std::future::ready(match answer {
            Receipt::Mined => Ok(Some(7)),
            Receipt::Unknown => Ok(None),
            Receipt::Error => Err(anyhow::anyhow!("scripted receipt failure")),
        }))
    }

    fn tx_known(&self, _hash: B256) -> SinkFuture<'_, anyhow::Result<bool>> {
        Box::pin(std::future::ready(match self.pass().carrier_known {
            Ok(true) => {
                self.log.lock().unwrap().push("InFlight");
                Ok(true)
            }
            Ok(false) => {
                self.log.lock().unwrap().push("Lost");
                Ok(false)
            }
            Err(()) => {
                self.log.lock().unwrap().push("KnownErr");
                Err(anyhow::anyhow!("scripted pool query failure"))
            }
        }))
    }

    fn send_raw(&self, raw: Vec<u8>) -> SinkFuture<'_, Result<String, RawSubmitError>> {
        let is_carrier = raw.as_slice() != RAW_BYTES;
        self.log.lock().unwrap().push(if is_carrier {
            "SendRawCarrier"
        } else {
            "SendRaw"
        });
        let pool = if is_carrier {
            self.pass().carrier_submit
        } else {
            self.pass().raw_submit
        };
        Box::pin(std::future::ready(match pool {
            Pool::Accepted => Ok(format!("0x{}", alloy_primitives::hex::encode(&raw))),
            Pool::Rejected => Err(RawSubmitError::Rejected {
                message: "scripted rejection".into(),
            }),
            Pool::Transport => Err(RawSubmitError::Transport(
                "scripted transport failure".into(),
            )),
        }))
    }

    fn sign_carrier(
        &self,
        _nonce: u64,
        _raw: Vec<u8>,
    ) -> SinkFuture<'_, anyhow::Result<(B256, Vec<u8>)>> {
        self.log.lock().unwrap().push("Sign");
        Box::pin(std::future::ready(match self.pass().sign {
            Ok(()) => Ok((SIGNED_CARRIER_HASH, CARRIER_BYTES.to_vec())),
            Err(()) => Err(anyhow::anyhow!("scripted signing failure")),
        }))
    }

    fn carrier_configured(&self) -> bool {
        self.script.carrier_configured
    }

    fn ledger(&self) -> &dyn SubmissionLedger {
        self
    }
}

impl SubmissionLedger for ScriptedSink {
    fn observe_inclusion(&self, _nonce: u64, _height: u64) -> Result<(), TrackerError> {
        self.log.lock().unwrap().push("Included");
        let mut store = self.store.lock().unwrap();
        match self.pass().observe {
            Ok(()) => {
                store.included = true;
                Ok(())
            }
            Err(()) => Err(TrackerError::Corrupt("scripted marker failure".into())),
        }
    }

    fn record_carrier_hash(&self, _nonce: u64, hash: Option<B256>) -> Result<(), TrackerError> {
        let ok = self.pass().persist.is_ok();
        self.log
            .lock()
            .unwrap()
            .push(if ok { "Persist" } else { "PersistErr" });
        if !ok {
            return Err(TrackerError::Corrupt("scripted persist failure".into()));
        }
        self.store.lock().unwrap().carrier_hash = hash;
        Ok(())
    }
}

/// Single-threaded executor for the sink futures (std only; a noop waker
/// suffices — the scripted futures never park).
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
    // Byte 0: configuration. Then one byte per operation per pass.
    if data.len() < 1 + PASSES * 8 {
        return;
    }
    let carrier_configured = data[0] & 1 == 0;
    let mut passes = [PassScript {
        raw_receipt: Receipt::Unknown,
        carrier_receipt: Receipt::Unknown,
        carrier_known: Ok(false),
        raw_submit: Pool::Transport,
        carrier_submit: Pool::Transport,
        sign: Err(()),
        persist: Err(()),
        observe: Err(()),
    }; PASSES];
    for (i, p) in passes.iter_mut().enumerate() {
        let b = &data[1 + i * 8..1 + (i + 1) * 8];
        *p = PassScript {
            raw_receipt: decode_receipt(b[0]),
            carrier_receipt: decode_receipt(b[1]),
            carrier_known: match b[2] % 3 {
                0 => Ok(true),
                1 => Ok(false),
                _ => Err(()),
            },
            raw_submit: decode_pool(b[3]),
            carrier_submit: decode_pool(b[4]),
            sign: if b[5] & 1 == 0 { Ok(()) } else { Err(()) },
            persist: if b[6] & 1 == 0 { Ok(()) } else { Err(()) },
            observe: if b[7] & 1 == 0 { Ok(()) } else { Err(()) },
        };
    }
    let script = Arc::new(Script {
        carrier_configured,
        passes,
    });

    let store = Arc::new(Mutex::new(ScriptStore {
        carrier_hash: None,
        included: false,
    }));
    let sink = ScriptedSink {
        script: script.clone(),
        pass_index: Mutex::new(0),
        store: store.clone(),
        metrics: Arc::new(PodseqMetrics::new()),
        log: Arc::new(Mutex::new(Vec::new())),
    };

    let mut state = PollState::default();
    for pass in 0..PASSES {
        *sink.pass_index.lock().unwrap() = pass;
        sink.log.lock().unwrap().clear();
        let current = *store.lock().unwrap();
        if current.included {
            break;
        }
        let submission = TrackedSubmission {
            nonce: NONCE,
            tx_bytes: RAW_BYTES.to_vec(),
            tx_hash: RAW_HASH,
            carrier_hash: current.carrier_hash,
            deadline_ms: 1,
            deadline_height: 10,
            first_seen_height: 1,
        };
        let observed = block_on(process_submission(
            &sink,
            sink.metrics.as_ref(),
            &mut state,
            &submission,
        ));
        let log_after = sink.log.lock().unwrap()[..].to_vec();
        let store_after = *store.lock().unwrap();

        // The oracle: the documented ladder restated with its own loop.
        let expected = oracle_pass(&script.passes[pass], &current, script.carrier_configured);
        if expected.aborted {
            assert!(
                observed.is_err(),
                "pass {pass}: ledger corruption must abort the pass (observed {observed:?}, log {log_after:?})"
            );
        } else {
            assert!(
                observed.is_ok(),
                "pass {pass}: contained failure surfaced as a pass abort: {observed:?}"
            );
            assert_eq!(
                store_after.carrier_hash, expected.carrier_hash,
                "pass {pass}: store carrier hash diverged (log {log_after:?})"
            );
        }
        assert_eq!(
            store_after.included, expected.included,
            "pass {pass}: inclusion marker diverged (log {log_after:?})"
        );
        assert_eq!(
            log_after.len(),
            expected.calls,
            "pass {pass}: call sequence diverged (observed {log_after:?}, expected {} calls)",
            expected.calls
        );

        // Structural invariants off the log, independent of the replay.
        check_log_invariants(&log_after);

        if expected.included || expected.aborted {
            break;
        }
    }

    // Counters: failures count every contained refusal, carriers count only
    // pool-accepted carriers. The replay walks the same pass sequence the
    // harness ran (stops on included/abort).
    let mut buffer = String::new();
    prometheus_client::encoding::text::encode(&mut buffer, &sink.metrics.registry).unwrap();
    let failures = counter_value(&buffer, "podseq_inbox_submit_failures_total");
    let carriers = counter_value(&buffer, "podseq_inbox_carriers_total");
    let expected = oracle_counters(&script);
    assert_eq!(
        (failures, carriers),
        expected,
        "counter totals diverged from the documented ladder"
    );
});

/// The oracle's view of one pass: expected call count, resulting store state,
/// inclusion flag, abort flag.
#[derive(Debug, Clone, Copy)]
struct OraclePass {
    calls: usize,
    carrier_hash: Option<B256>,
    included: bool,
    aborted: bool,
}

fn oracle_pass(s: &PassScript, store: &ScriptStore, configured: bool) -> OraclePass {
    let mut calls = 0usize;
    let mut hash = store.carrier_hash;
    let abort = |calls: usize, hash: Option<B256>| OraclePass {
        calls,
        carrier_hash: hash,
        included: false,
        aborted: true,
    };
    let contained = |calls: usize, hash: Option<B256>| OraclePass {
        calls,
        carrier_hash: hash,
        included: false,
        aborted: false,
    };

    // Raw guard.
    calls += 1;
    match s.raw_receipt {
        Receipt::Mined => {
            calls += 1; // the inclusion marker write
            if s.observe.is_err() {
                return abort(calls, hash);
            }
            return OraclePass {
                calls,
                carrier_hash: hash,
                included: true,
                aborted: false,
            };
        }
        Receipt::Error => {
            return contained(calls, hash);
        }
        Receipt::Unknown => {}
    }

    // Carrier guard: only a stored hash gets checked.
    if hash.is_some() {
        calls += 1;
        match s.carrier_receipt {
            Receipt::Mined => {
                calls += 1;
                if s.observe.is_err() {
                    return abort(calls, hash);
                }
                return OraclePass {
                    calls,
                    carrier_hash: hash,
                    included: true,
                    aborted: false,
                };
            }
            Receipt::Error => {
                return contained(calls, hash);
            }
            Receipt::Unknown => {
                calls += 1;
                match s.carrier_known {
                    Ok(true) => {
                        // In flight: wait, never re-sign.
                        return contained(calls, hash);
                    }
                    Ok(false) => {
                        // Lost: clear the hash (a store failure aborts the
                        // pass — the clear is a ledger write like any other).
                        calls += 1;
                        if s.persist.is_err() {
                            return abort(calls, hash);
                        }
                        hash = None;
                    }
                    Err(()) => {
                        return contained(calls, hash);
                    }
                }
            }
        }
    }

    // Submit raw; carry only on a deterministic pool rejection.
    calls += 1;
    match s.raw_submit {
        Pool::Accepted => OraclePass {
            calls,
            carrier_hash: hash,
            included: false,
            aborted: false,
        },
        Pool::Transport => {
            // The call may still be in flight: never carry.
            contained(calls, hash)
        }
        Pool::Rejected => {
            if !configured {
                return contained(calls, hash);
            }
            calls += 1; // sign
            if s.sign.is_err() {
                return contained(calls, hash);
            }
            calls += 1; // persist (before any pool call)
            if s.persist.is_err() {
                return contained(calls, hash);
            }
            hash = Some(SIGNED_CARRIER_HASH);
            calls += 1; // carrier pool call
            match s.carrier_submit {
                Pool::Accepted => OraclePass {
                    calls,
                    carrier_hash: hash,
                    included: false,
                    aborted: false,
                },
                Pool::Transport | Pool::Rejected => contained(calls, hash),
            }
        }
    }
}

/// Replays the whole run the harness performed, returning the expected
/// (failures, carriers) counter totals.
fn oracle_counters(script: &Script) -> (u64, u64) {
    let mut failures = 0u64;
    let mut carriers = 0u64;
    let mut store = ScriptStore {
        carrier_hash: None,
        included: false,
    };
    for pass in script.passes {
        if store.included {
            break;
        }
        count_events(
            &pass,
            &store,
            script.carrier_configured,
            &mut failures,
            &mut carriers,
        );
        let outcome = oracle_pass(&pass, &store, script.carrier_configured);
        if outcome.aborted || outcome.included {
            break;
        }
        store.carrier_hash = outcome.carrier_hash;
        store.included = outcome.included;
    }
    (failures, carriers)
}

/// The ladder's counting rule, restated: every contained refusal counts one
/// failure; only a pool-accepted carrier counts a carrier. An aborting pass
/// stops the replay where it aborts.
fn count_events(
    s: &PassScript,
    store: &ScriptStore,
    configured: bool,
    failures: &mut u64,
    carriers: &mut u64,
) {
    match s.raw_receipt {
        Receipt::Mined => return,
        Receipt::Error => {
            *failures += 1;
            return;
        }
        Receipt::Unknown => {}
    }
    if store.carrier_hash.is_some() {
        match s.carrier_receipt {
            Receipt::Mined => return,
            Receipt::Error => {
                *failures += 1;
                return;
            }
            Receipt::Unknown => match s.carrier_known {
                Ok(true) => return,
                Ok(false) => {
                    // The clear is a ledger write: a failure aborts the pass
                    // without counting a failure.
                    if s.persist.is_err() {
                        return;
                    }
                }
                Err(()) => {
                    *failures += 1;
                    return;
                }
            },
        }
    }
    match s.raw_submit {
        Pool::Accepted => return,
        Pool::Transport => {
            *failures += 1;
            return;
        }
        Pool::Rejected => {
            if !configured {
                *failures += 1;
                return;
            }
            if s.sign.is_err() {
                *failures += 1;
                return;
            }
            if s.persist.is_err() {
                *failures += 1;
                return;
            }
            match s.carrier_submit {
                Pool::Accepted => *carriers += 1,
                Pool::Transport | Pool::Rejected => *failures += 1,
            }
        }
    }
}

/// Structural invariants off the log, independent of the replay.
fn check_log_invariants(log: &[&'static str]) {
    // Persist strictly before the carrier enters the pool, and never a
    // carrier pool call without a durable hash.
    if let Some(carrier_idx) = log.iter().position(|c| *c == "SendRawCarrier") {
        let persist_idx = log.iter().position(|c| *c == "Persist");
        assert!(
            matches!(persist_idx, Some(p) if p < carrier_idx),
            "a carrier entered the pool before its hash was durable (log {log:?})"
        );
        assert!(
            log[carrier_idx + 1..]
                .iter()
                .all(|c| *c != "SendRawCarrier"),
            "the carrier entered the pool twice in one pass (log {log:?})"
        );
    }
    // No signing or carrying after an in-flight verdict: the pool would
    // reject an identical resend as "already known".
    if let Some(inflight_idx) = log.iter().position(|c| *c == "InFlight") {
        assert!(
            !log[inflight_idx..]
                .iter()
                .any(|c| matches!(*c, "Sign" | "Persist" | "PersistErr" | "SendRawCarrier")),
            "carrier work continued after an in-flight verdict (log {log:?})"
        );
    }
    // Inclusion at most once per pass.
    assert!(
        log.iter().filter(|c| **c == "Included").count() <= 1,
        "double inclusion marker in one pass (log {log:?})"
    );
}

fn counter_value(text: &str, name: &str) -> u64 {
    text.lines()
        .find_map(|l| l.strip_prefix(name)?.trim().parse::<u64>().ok())
        .unwrap_or_else(|| panic!("counter {name} missing from metrics output"))
}
