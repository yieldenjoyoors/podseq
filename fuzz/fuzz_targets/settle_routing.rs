//! Fuzzes the sequencer's settle routing core: `settle_retry_loop` over the
//! classified settle outcomes (commit, equivocation halt, deadline re-gate,
//! transient retry) against an independent model of the documented routing
//! table (force-inclusion.md, "Sequencer responsibilities").
//!
//! The K2 risk is gas-burning or stuck settlement: an equivocation resubmitted
//! forever (every abort burns ~1M MIST live), a deadline abort retried without
//! re-checking the inclusion gate (the same bytes abort again until inclusion
//! reopens the gate), or a stop where the settle was recoverable. The harness
//! scripts each attempt's result from the whole `SettlementError` space (every
//! abort class by module+code, plus the opaque transports), each gate verdict,
//! a mid-run shutdown flip, and a preset shutdown; the oracle replays the
//! routing with its own loop and compares the outcome, the attempt count, the
//! abort counter, the backoff sequence, and the gate-consult log. A
//! differential failure means implementation or documentation drifted: an
//! abort routed as transient, a halt resubmitted, a re-gate skipped or run on
//! a non-deadline failure, a wrong backoff step, or a recoverable settle
//! stopped.

#![no_main]

use libfuzzer_sys::fuzz_target;
use podseq::inbox::settle_retry_loop;
use podseq::metrics::PodseqMetrics;
use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

/// One scripted settle attempt: any `Result<(), SettlementError>` the real
/// commit path can return. `Abort` mirrors `SettlementError::MoveAbort` —
/// the module and code are the whole classification surface.
#[derive(Debug, Clone, Copy)]
enum Attempt {
    Ok,
    Abort(&'static str, u64),
    Execution,
    Rpc,
    Key,
    Io,
}

const ATTEMPTS: usize = 12;
const GATES: usize = 12;

/// Decodes one attempt byte. The distribution covers every documented route:
/// commit, `inbox` deadline (re-gate), both `settlement` equivocation codes
/// (stop), `settlement` rotation and unknown aborts (transient-class), and
/// the non-abort failures (transient-class).
fn decode_attempt(b: u8) -> Attempt {
    match b % 16 {
        0 | 1 => Attempt::Ok,
        // `inbox.move` E_DEADLINE_EXCEEDED.
        2 | 3 => Attempt::Abort("inbox", 4),
        // `settlement.move` E_CONFLICTING_BLOB.
        4 | 5 => Attempt::Abort("settlement", 1),
        // `settlement.move` E_STATE_ROOT_CONFLICT.
        6 => Attempt::Abort("settlement", 12),
        // `settlement.move` E_ROTATED.
        7 | 8 => Attempt::Abort("settlement", 2),
        // Unknown abort code in a known module: classification is Other.
        9 => Attempt::Abort("settlement", 9),
        // Known code in an unknown module: classification is Other.
        10 => Attempt::Abort("other_module", 4),
        11 | 12 => Attempt::Execution,
        13 => Attempt::Rpc,
        14 => Attempt::Key,
        _ => Attempt::Io,
    }
}

impl Attempt {
    fn into_result(self) -> Result<(), podseq_sui::SettlementError> {
        use podseq_sui::SettlementError;
        match self {
            Attempt::Ok => Ok(()),
            Attempt::Abort(module, code) => Err(SettlementError::MoveAbort {
                label: "settle".into(),
                module: module.into(),
                code,
            }),
            Attempt::Execution => Err(SettlementError::Execution("scripted failure".into())),
            Attempt::Rpc => Err(SettlementError::Rpc("scripted rpc failure".into())),
            Attempt::Key => Err(SettlementError::Key("scripted key failure".into())),
            Attempt::Io => Err(SettlementError::Io(std::io::Error::new(
                std::io::ErrorKind::Other,
                "scripted io failure",
            ))),
        }
    }
}

/// The oracle's routing table: the documented routing restated with its own
/// match, not by calling `settle_outcome`/`abort_class`. The literals are the
/// Move abort constants the docs pin (`E_DEADLINE_EXCEEDED` 4 in the inbox,
/// `E_CONFLICTING_BLOB` 1 and `E_STATE_ROOT_CONFLICT` 12 in settlement,
/// `E_ROTATED` 2).
enum Route {
    Committed,
    Stop,
    Regate,
    RetryBackoff,
}

fn oracle_route(attempt: &Attempt) -> Route {
    match attempt {
        Attempt::Ok => Route::Committed,
        Attempt::Abort("inbox", 4) => Route::Regate,
        Attempt::Abort("settlement", 1) | Attempt::Abort("settlement", 12) => Route::Stop,
        // E_ROTATED clears on the watcher's key swap; an unknown abort has no
        // decidable class; the non-abort failures are transports. All retry.
        _ => Route::RetryBackoff,
    }
}

/// The oracle: the documented routing replayed with its own loop over the
/// same script. Returns the outcome, the attempt count, the abort-counter
/// total, the recorded sleep sequence, and the verdict the gate returned per
/// consult (consults happen only where the routing says so).
fn model_run(
    attempts: &[Attempt],
    gates: &[bool],
    initial_ms: u64,
    max_ms: u64,
    flip_at: Option<usize>,
    start_shutdown: bool,
) -> (Option<()>, u32, u64, Vec<Duration>, Vec<bool>) {
    let mut backoff = Duration::from_millis(initial_ms);
    let max_backoff = Duration::from_millis(max_ms);
    let mut attempt_i = 0usize;
    let mut gate_i = 0usize;
    let mut aborts = 0u64;
    let mut sleeps = Vec::new();
    let mut consulted = Vec::new();
    let mut shutdown = start_shutdown;
    let outcome = loop {
        if shutdown {
            break None;
        }
        // Script exhausted = the chain recovered: the commit succeeds.
        let attempt = attempts.get(attempt_i).cloned().unwrap_or(Attempt::Ok);
        attempt_i += 1;
        if Some(attempt_i - 1) == flip_at {
            shutdown = true;
        }
        match oracle_route(&attempt) {
            Route::Committed => break Some(()),
            Route::Stop => {
                aborts += 1;
                break None;
            }
            Route::Regate => {
                aborts += 1;
                let verdict = gates.get(gate_i).copied().unwrap_or(true);
                gate_i += 1;
                consulted.push(verdict);
                if !verdict {
                    break None;
                }
            }
            Route::RetryBackoff => {}
        }
        sleeps.push(backoff);
        backoff = backoff.saturating_mul(2).min(max_backoff);
    };
    (outcome, attempt_i as u32, aborts, sleeps, consulted)
}

/// Single-threaded executor for the routing futures (std only; a noop waker
/// suffices — the scripted closures never park, and the injected sleep is
/// already a no-op).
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
    // Header: backoff config, shutdown script, exhausted-gate default. Then
    // one byte per attempt result and one per gate verdict.
    if data.len() < 3 + ATTEMPTS + GATES {
        return;
    }
    // Backoff values only matter through the oracle's arithmetic; keep them
    // small so `Duration * 2` can never overflow (the production multiply
    // panics on overflow — the cap stays inside u64 millis by construction).
    let initial_ms = u64::from(data[0] & 0x0F) + 1;
    let max_ms = initial_ms << ((data[0] >> 4) & 0x07);
    let start_shutdown = data[1] & 0x80 != 0;
    let flip_at = if data[1] & 0x7F == 0x7F {
        None
    } else {
        Some(usize::from(data[1] & 0x7F) % (ATTEMPTS + 1))
    };
    let gate_default = data[2] & 1 == 0;
    let mut attempts = [Attempt::Ok; ATTEMPTS];
    for (i, slot) in attempts.iter_mut().enumerate() {
        *slot = decode_attempt(data[3 + i]);
    }
    let mut gates = [true; GATES];
    for (i, slot) in gates.iter_mut().enumerate() {
        *slot = data[3 + ATTEMPTS + i] & 1 == 0;
    }

    let shutting_down = Arc::new(AtomicBool::new(start_shutdown));
    let metrics = PodseqMetrics::new();
    let attempts_log = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let gate_log: Arc<Mutex<Vec<bool>>> = Arc::new(Mutex::new(Vec::new()));
    let sleep_log: Arc<Mutex<Vec<Duration>>> = Arc::new(Mutex::new(Vec::new()));

    let script: Arc<Mutex<Vec<Attempt>>> = Arc::new(Mutex::new(attempts.to_vec()));
    let gate_script: Arc<Mutex<VecDeque<bool>>> =
        Arc::new(Mutex::new(gates.iter().copied().collect()));

    let attempt_handle = Arc::clone(&attempts_log);
    let gate_handle = Arc::clone(&gate_log);
    let sleep_handle = Arc::clone(&sleep_log);
    let shutdown_handle = Arc::clone(&shutting_down);
    let flip_handle = Arc::clone(&script);
    let flip_at_harness = flip_at;
    let attempts_counter = Arc::clone(&attempts_log);

    let committed = block_on(settle_retry_loop(
        &shutting_down,
        Duration::from_millis(initial_ms),
        Duration::from_millis(max_ms),
        &metrics,
        || {
            let gate_log = Arc::clone(&gate_handle);
            let gate_script = Arc::clone(&gate_script);
            async move {
                let verdict = gate_script
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(gate_default);
                gate_log.lock().unwrap().push(verdict);
                verdict
            }
        },
        || {
            let attempts_log = Arc::clone(&attempt_handle);
            let shutdown_handle = Arc::clone(&shutdown_handle);
            let script = Arc::clone(&flip_handle);
            let flip_at = flip_at_harness;
            async move {
                let n = attempts_log.fetch_add(1, Ordering::SeqCst);
                let attempt = script
                    .lock()
                    .unwrap()
                    .get(usize::try_from(n).unwrap())
                    .copied()
                    .unwrap_or(Attempt::Ok);
                if Some(n as usize) == flip_at {
                    shutdown_handle.store(true, Ordering::SeqCst);
                }
                attempt.into_result()
            }
        },
        |d: Duration| {
            let sleep_log = Arc::clone(&sleep_handle);
            async move {
                sleep_log.lock().unwrap().push(d);
            }
        },
    ));

    let observed_attempts = attempts_counter.load(Ordering::SeqCst);
    let (expected_outcome, expected_attempts, expected_aborts, expected_sleeps, expected_gate) =
        model_run(
            &attempts,
            &gates,
            initial_ms,
            max_ms,
            flip_at,
            start_shutdown,
        );

    assert_eq!(
        committed, expected_outcome,
        "differential failure: routing outcome drifted from the documented table"
    );
    assert_eq!(
        observed_attempts, expected_attempts,
        "differential failure: attempt count drifted (a stop that resubmitted, or a retry that stopped)"
    );
    assert_eq!(
        metrics.settlement_abort.get(),
        expected_aborts,
        "differential failure: podseq_settlement_abort_total drifted"
    );
    assert_eq!(
        *sleep_log.lock().unwrap(),
        expected_sleeps,
        "differential failure: backoff sequence drifted (doubling or cap is wrong)"
    );
    assert_eq!(
        *gate_log.lock().unwrap(),
        expected_gate,
        "differential failure: the gate was consulted at the wrong positions or counted wrong verdicts"
    );
});
