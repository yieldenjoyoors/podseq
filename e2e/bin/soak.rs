//! Soak runner: the continuous-operation harness for the 14-day testnet
//! soak (mainnet plan Phase 1).
//!
//! Brings the full compose stack up — sequencer, full node, Walrus daemon —
//! then loops forever (or until `--max-hours`, or Ctrl-C):
//!
//! 1. A health pass: the sequencer's RPC serves blocks, settlement keeps
//!    advancing on chain, and the full node's deadline verdict stays
//!    Active. Every pass is journaled; consecutive failures are one
//!    incident until a passing pass closes it.
//! 2. Due drills, at most one per pass: the rotation drill daily (K4),
//!    the halt/recovery drill weekly (K2). A failed drill does not abort
//!    the soak — the next check re-runs it.
//! 3. At each UTC-day rollover, the previous day's digest is printed.
//!
//! All decisions come from `podseq_e2e::soak`, which folds the persistent
//! journal — the runner restarts into the same cadence and incident state
//! with no stored state of its own. The exit code is the Phase-1 exit
//! signal: zero only when no incident is still open at shutdown.
//!
//! ```text
//! soak --journal soak.jsonl [--interval-secs 120] [--rotation-hours 24]
//!      [--halt-days 7] [--max-hours 336] [--rpc-port N] [--engine-port N]
//!      [--walrus-port N]
//! ```
//!
//! Requires docker and the funded Sui key (CI secret `SUI_SIGNER_KEY` or
//! `docker/secrets/sui.key`), exactly like the full-stack e2e. The runner
//! does NOT refill gas by itself: an operator refills with
//! `faucet-refill` before starting, and the node's own gas watcher covers
//! the run from its reserve.

use std::time::Duration;

use anyhow::{bail, Context, Result};

use podseq_e2e::drills::{
    full_node_gauge, run_full_node_halt_drill, run_rotation_drill, sui_query_retrying,
    wait_for_config_id, wait_for_full_node_status, SUI_RPC,
};
use podseq_e2e::eth::eth_block_number;
use podseq_e2e::full_node_config_toml;
use podseq_e2e::run_budget;
use podseq_e2e::soak::{
    day_digest, drills_due, soak_summary, utc_day, DrillKind, DrillPolicy, DrillRecord,
    HealthRecord, SoakEntry, SoakJournal,
};
use podseq_e2e::{require_docker, sui_signer_key, FullStack};

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock before the epoch")
        .as_millis() as u64
}

/// One health pass's outcome.
struct PassOutcome {
    ok: bool,
    detail: String,
}

/// Advances the health tracker: the settlement height may sit still for one
/// pass (DA batches flush by age, up to two minutes apart), but two
/// consecutive passes at the same height are a stall. Gauges scrape as i64.
struct HealthTracker {
    last_l2: Option<u64>,
    last_settle: Option<i64>,
    settle_stall_passes: u32,
}

impl HealthTracker {
    fn new() -> Self {
        Self {
            last_l2: None,
            last_settle: None,
            settle_stall_passes: 0,
        }
    }
}

/// One pass: scrape the sequencer's RPC and the full node's gauges, judge
/// continuity, and render the journal detail line.
async fn health_pass(
    stack: &FullStack,
    http: &reqwest::Client,
    tracker: &mut HealthTracker,
) -> PassOutcome {
    let rpc_url = stack.ports().rpc_url();
    let l2 = eth_block_number(http, &rpc_url).await;
    let l2_height = l2.as_ref().ok().copied();
    let settle = full_node_gauge(http, stack, "podseq_settlement_height")
        .await
        .unwrap_or(None);
    let verdict = full_node_gauge(http, stack, "podseq_deadline_status")
        .await
        .unwrap_or(None);

    let mut problems: Vec<String> = Vec::new();

    let rpc_error = l2.as_ref().err().map(|e| e.to_string());
    match l2 {
        Ok(h) if h > 0 => match tracker.last_l2 {
            Some(last) if h <= last => problems.push(format!("L2 height stalled at {h}")),
            _ => {}
        },
        Ok(h) => problems.push(format!("L2 height is {h} (never produced)")),
        Err(_) => problems.push(format!("sequencer RPC: {}", rpc_error.unwrap_or_default())),
    }
    if let Some(h) = l2_height {
        tracker.last_l2 = Some(h);
    }

    if let Some(s) = settle {
        if tracker.last_settle == Some(s) {
            tracker.settle_stall_passes += 1;
        } else {
            tracker.settle_stall_passes = 0;
        }
        tracker.last_settle = Some(s);
        if tracker.settle_stall_passes >= 2 {
            problems.push(format!(
                "settlement stalled: height {s} for {} passes",
                tracker.settle_stall_passes
            ));
        }
    } else {
        problems.push("settlement height unreadable".to_string());
    }

    match verdict {
        Some(1) => {}
        Some(v) => problems.push(format!("deadline verdict {v} (1 is Active)")),
        None => problems.push("deadline verdict unreadable".to_string()),
    }

    let detail = format!(
        "l2={:?} settle={:?} verdict={:?}{}",
        l2.ok(),
        settle,
        verdict,
        if problems.is_empty() {
            String::new()
        } else {
            format!(" — {}", problems.join("; "))
        }
    );
    PassOutcome {
        ok: problems.is_empty(),
        detail,
    }
}

/// Runs one drill to completion, journals it, and prints the outcome. A
/// failed drill does NOT abort the soak: the cadence re-runs it at the next
/// check, and the incident fold sees any stack sickness via the health
/// passes around it.
async fn run_drill(
    journal: &mut SoakJournal,
    kind: DrillKind,
    fut: impl std::future::Future<Output = Result<()>>,
) {
    let started_ms = unix_ms();
    let (ok, note) = match fut.await {
        Ok(()) => (true, "ok".to_string()),
        Err(e) => (false, format!("{e:#}")),
    };
    let finished_ms = unix_ms();
    let label = match kind {
        DrillKind::Rotation => "rotation",
        DrillKind::HaltRecovery => "halt/recovery",
    };
    println!(
        "soak: {label} drill {} ({} s) — {note}",
        if ok { "passed" } else { "FAILED" },
        (finished_ms - started_ms) / 1000
    );
    if let Err(e) = journal.append(SoakEntry::Drill(DrillRecord {
        drill: kind,
        started_ms,
        finished_ms,
        ok,
        note,
    })) {
        eprintln!("soak: could not journal the drill record: {e:#}");
    }
}

/// Prints the previous UTC day's digest at the rollover.
fn print_digest(journal: &SoakJournal, day: &str) {
    match day_digest(journal.entries(), day) {
        Ok(d) => println!(
            "soak: digest {day} — passes {} failures {} rotation ok {} halt ok {} \
             drills failed {} incidents opened {} closed {} open at eod {} longest gap {} min",
            d.passes,
            d.failures,
            d.rotation_drills_ok,
            d.halt_drills_ok,
            d.drills_failed,
            d.incidents_opened,
            d.incidents_closed,
            d.incidents_open_eod,
            d.longest_gap_ms / 60_000
        ),
        Err(e) => eprintln!("soak: digest for {day} failed: {e:#}"),
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> Result<()> {
    let mut journal_path = std::path::PathBuf::from("soak-journal.jsonl");
    let mut interval = Duration::from_secs(120);
    let mut policy = DrillPolicy::default();
    let mut max_hours: Option<f64> = None;
    let mut rpc_port = 18745_u16;
    let mut engine_port = 18751_u16;
    let mut walrus_port = 18761_u16;

    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let mut next = || {
            args.next()
                .ok_or_else(|| anyhow::anyhow!("missing value for {flag}"))
        };
        match flag.as_str() {
            "--journal" => journal_path = next()?.parse().context("--journal is a path")?,
            "--interval-secs" => {
                interval = Duration::from_secs(next()?.parse().context("--interval-secs is a u64")?)
            }
            "--rotation-hours" => {
                policy.rotation_ms = next()?
                    .parse::<u64>()
                    .context("--rotation-hours is a u64")?
                    * 3_600_000
            }
            "--halt-days" => {
                policy.halt_ms =
                    next()?.parse::<u64>().context("--halt-days is a u64")? * 86_400_000
            }
            "--max-hours" => max_hours = Some(next()?.parse().context("--max-hours is an f64")?),
            "--rpc-port" => rpc_port = next()?.parse().context("--rpc-port is a u16")?,
            "--engine-port" => engine_port = next()?.parse().context("--engine-port is a u16")?,
            "--walrus-port" => walrus_port = next()?.parse().context("--walrus-port is a u16")?,
            other => bail!("unknown flag {other}"),
        }
    }

    require_docker();
    // The lib helper hands back the raw key string; the drill functions take
    // the parsed key.
    let key_str = sui_signer_key()?.context("no funded Sui key available")?;
    let sui_key = podseq_sui::parse_signer_key(&key_str)
        .map_err(|e| anyhow::anyhow!("invalid sui key: {e}"))?;

    let mut journal = SoakJournal::open(&journal_path)
        .with_context(|| format!("opening the soak journal {}", journal_path.display()))?;
    if !journal.entries().is_empty() {
        let summary = soak_summary(journal.entries());
        println!(
            "soak: resuming from {} journal entries ({} open incidents)",
            journal.entries().len(),
            summary.open_incidents
        );
    }

    // Operators refill before a soak: the runner refuses to start under one
    // run budget (the deploy alone would starve) and lets the node's gas
    // watcher cover the rest from its reserve.
    let sender = sui_key.public_key().derive_address().to_string();
    let balance = sui_query_retrying(|| async {
        podseq_sui::settlement::sui_balance(SUI_RPC, &sender)
            .await
            .context("checking SUI balance")
    })
    .await?;
    let budget = run_budget::combined_run_budget_mist();
    if balance < budget {
        bail!(
            "funded key {sender} holds {balance} MIST, under the {budget} MIST run budget; \
             refill first: cargo build --release -p podseq-e2e --bin faucet-refill && \
             ./target/release/faucet-refill --recipient {sender}"
        );
    }
    println!("soak: funded key {sender} holds {balance} MIST");

    let stack = FullStack::start(rpc_port, engine_port, walrus_port)
        .await
        .context("starting the soak stack")?;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;

    // The full node is soak infrastructure, not drill scaffolding: bring it
    // up before the first pass and require an Active verdict, then seed the
    // continuity tracker from the same read.
    let registry_id = wait_for_config_id(&stack, "sui", "registry_id").await?;
    let inbox_id = wait_for_config_id(&stack, "sui", "inbox_id").await?;
    let package_id = wait_for_config_id(&stack, "sui", "settlement_package_id").await?;
    let vault_id = wait_for_config_id(&stack, "bridge", "vault_id")
        .await
        .context("bridge vault id missing from the deploy writeback")?;
    stack
        .write_full_node_config(&full_node_config_toml(
            podseq_e2e::walrus::e2e_walrus_config(),
            SUI_RPC,
            &package_id,
            &registry_id,
            &inbox_id,
            &sui_key.public_key().to_string(),
        ))
        .context("rendering the full-node config")?;
    stack
        .up_full_node()
        .await
        .context("bringing up the full-node leg")?;
    let active = wait_for_full_node_status(&http, &stack, 1, Duration::from_secs(240))
        .await
        .context("full node never reported an Active deadline verdict")?;
    println!("soak: full node verifying deadlines (verdict Active, overdue {active} s)");

    let start_ms = unix_ms();
    let mut tracker = HealthTracker::new();
    let mut last_day = utc_day(start_ms);
    let mut signalled = false;

    loop {
        let now_ms = unix_ms();
        if let Some(max) = max_hours {
            if now_ms.saturating_sub(start_ms) >= (max * 3_600.0) as u64 * 1_000 {
                println!("soak: --max-hours reached");
                break;
            }
        }

        let today = utc_day(now_ms);
        if today != last_day {
            print_digest(&journal, &last_day);
            last_day = today;
        }

        let outcome = health_pass(&stack, &http, &mut tracker).await;
        println!(
            "soak: pass {} — {}",
            if outcome.ok { "ok" } else { "FAIL" },
            outcome.detail
        );
        journal
            .append(SoakEntry::Health(HealthRecord {
                at_ms: unix_ms(),
                ok: outcome.ok,
                detail: outcome.detail,
            }))
            .context("journaling the health pass")?;

        let due = drills_due(journal.entries(), unix_ms(), &policy);
        if due.rotation {
            let stack_ref = &stack;
            let key_ref = &sui_key;
            let package = package_id.clone();
            let vault = vault_id.clone();
            run_drill(&mut journal, DrillKind::Rotation, async move {
                run_rotation_drill(stack_ref, key_ref, &package, &vault).await
            })
            .await;
        } else if due.halt {
            let stack_ref = &stack;
            let key_ref = &sui_key;
            let package = package_id.clone();
            run_drill(&mut journal, DrillKind::HaltRecovery, async move {
                run_full_node_halt_drill(stack_ref, key_ref, &package).await
            })
            .await;
        }

        tokio::select! {
            () = tokio::time::sleep(interval) => {}
            _ = tokio::signal::ctrl_c() => {
                println!("soak: Ctrl-C");
                signalled = true;
            }
        }
        if signalled {
            break;
        }
    }

    journal
        .append(SoakEntry::SoakEnd { at_ms: unix_ms() })
        .context("journaling the soak end")?;
    let summary = soak_summary(journal.entries());
    println!("soak: final report\n{}", summary.render());
    if summary.open_incidents > 0 {
        bail!(
            "{} incident(s) still open at soak end — the soak exits red",
            summary.open_incidents
        );
    }
    Ok(())
}
