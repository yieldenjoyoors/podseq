//! The drill library: the K2/K3/K4 drills the full-stack e2e and the soak
//! runner both drive.
//!
//! Extracted from `tests/full_stack.rs` so the soak cadence (rotation daily,
//! halt/recovery weekly) runs the exact same drills CI runs. The forced-
//! inclusion and carrier drills stay in the e2e test: they ride every run,
//! not the soak schedule.

use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use sui_crypto::ed25519::Ed25519PrivateKey;
use sui_crypto::SuiSigner;
use sui_sdk_types::{Address, Identifier};
use sui_transaction_builder::{Function, ObjectInput, TransactionBuilder};

use crate::full_node_config_toml;
use crate::parse_prom_gauge;
use crate::resolve_log_dir;
use crate::run_budget;
use crate::walrus;
use crate::write_evidence;
use crate::FullStack;
use podseq_sui::inbox::SuiInboxTransport;
use podseq_sui::rotation::{self, OpsCaps, Role, RotationTargets, RotationWatcher};
use podseq_sui::settlement::{commitment_at, latest_height, sui_balance, table_uid};

/// Public Sui testnet the drills read and settle against.
pub const SUI_RPC: &str = "https://fullnode.testnet.sui.io:443";

// ---------- Rotation drill (K4) ----------

/// The soak's daily rotation drill: the full ceremony in one call — the
/// staging prefix (request at the minimum timelock, visible pending on both
/// objects, cancelled) followed by the hot swap (re-request, watcher claim →
/// adopt → retire, settlement continuing under the staged key, and the full
/// node syncing through the swap). The e2e splits the two halves around the
/// halt drill; on the soak cadence they run back to back.
pub async fn run_rotation_drill(
    stack: &FullStack,
    sui_key: &Ed25519PrivateKey,
    package_id: &str,
    vault_id: &str,
) -> Result<()> {
    run_rotation_drill_stage(stack, sui_key, package_id, vault_id)
        .await
        .context("rotation drill staging failed")?;
    run_rotation_drill_finish(stack, sui_key, package_id, vault_id)
        .await
        .context("rotation drill finish failed")
}

/// Everything the drill needs to name the ceremony: the watcher over both
/// rotation states, the staged key's address, the object ids, and both
/// `OpsCap`s from the config the deploy wrote back.
#[allow(clippy::type_complexity)]
pub async fn rotation_drill_parts(
    stack: &FullStack,
    sui_key: &Ed25519PrivateKey,
    package_id: &str,
    vault_id: &str,
) -> Result<(
    RotationWatcher<SuiInboxTransport>,
    sui_sdk_types::Address,
    RotationTargets,
    OpsCaps,
)> {
    let registry_id = wait_for_config_id(stack, "sui", "registry_id").await?;
    let settler_cap = wait_for_config_id(stack, "sui", "ops_cap_id").await?;
    let bridge_cap = wait_for_config_id(stack, "bridge", "ops_cap_id")
        .await
        .context("bridge.ops_cap_id missing from the deploy writeback")?;
    let staged_raw = std::fs::read_to_string(stack.staged_key_path())
        .context("reading the staged rotation key")?;
    let staged_key = podseq_sui::parse_signer_key(staged_raw.trim())
        .map_err(|e| anyhow!("parsing the staged rotation key: {e}"))?;
    let staged_addr = staged_key.public_key().derive_address();

    let targets = RotationTargets {
        package: package_id.parse().context("parsing the package id")?,
        registry: registry_id.parse().context("parsing the registry id")?,
        vault: vault_id.parse().context("parsing the vault id")?,
    };
    eprintln!(
        "e2e: rotation drill watcher inputs: package={} registry={} vault={}",
        package_id, registry_id, vault_id
    );
    let ops = OpsCaps {
        settler_cap: settler_cap
            .parse()
            .context("parsing the settler ops cap id")?,
        bridge_cap: bridge_cap
            .parse()
            .context("parsing the bridge ops cap id")?,
    };
    let active = sui_key.public_key().derive_address();
    let watcher = RotationWatcher::new(
        SuiInboxTransport::new(SUI_RPC),
        targets.package,
        targets.registry,
        targets.vault,
        active,
        Some(staged_addr),
    );
    Ok((watcher, staged_addr, targets, ops))
}

/// Reads both rotation states and folds them through the watcher's role
/// table. Retried like every read: gRPC hiccups must not fail the drill.
pub async fn rotation_roles(
    watcher: &RotationWatcher<SuiInboxTransport>,
) -> Result<(Role, Role, podseq_sui::rotation::RotationStatus)> {
    let status =
        sui_query_retrying(|| async { watcher.status().await.map_err(anyhow::Error::from) })
            .await
            .context("reading the rotation states")?;
    let (settler, vault) = watcher.roles(&status);
    Ok((settler, vault, status))
}

/// The drill's staging half, run early in the test while the rest of the
/// course proceeds: funds the staged key, then exercises the ceremony's
/// steering prefix — the `OpsCap` holder requests the rotation at the
/// on-chain minimum timelock (visible as pending on BOTH objects), and the
/// authority cancels it. Nothing swaps here: the claim would change the
/// block-signing key mid-run, and the halt drill wants a rotation-free
/// chain around its forced-entry window (the finish claims after it).
pub async fn run_rotation_drill_stage(
    stack: &FullStack,
    sui_key: &Ed25519PrivateKey,
    package_id: &str,
    vault_id: &str,
) -> Result<()> {
    let (watcher, staged_addr, targets, ops) =
        rotation_drill_parts(stack, sui_key, package_id, vault_id).await?;

    let (settler, vault, _) = rotation_roles(&watcher).await?;
    anyhow::ensure!(
        matches!(
            (settler.clone(), vault.clone()),
            (Role::Active, Role::Active)
        ),
        "chain not in the pre-rotation state before staging: settler {settler:?} vault {vault:?}"
    );

    // Deficit-based funding, retried through same-sender races: the staged
    // key is a deterministic child now, so its balance carries across runs
    // and this usually transfers nothing at all. The transfer itself is
    // verified on chain before the drill proceeds (see ensure_staged_funded).
    ensure_staged_funded(SUI_RPC, sui_key, staged_addr).await?;
    println!("e2e: staged rotation key {staged_addr} funded");

    rotation::submit_request(
        SUI_RPC,
        sui_key,
        &targets,
        &ops,
        staged_addr,
        rotation::MIN_DELAY_MS,
    )
    .await
    .context("staging the rotation request")?;

    let (settler, vault, status) = rotation_roles(&watcher).await?;
    let pending_ok = |state: &podseq_sui::rotation::RotationState| {
        state
            .pending
            .as_ref()
            .is_some_and(|p| p.to == staged_addr && p.eligible_at_ms > status.now_ms)
    };
    anyhow::ensure!(
        matches!(
            (settler.clone(), vault.clone()),
            (Role::WaitingClaim { .. }, Role::WaitingClaim { .. })
        ) && pending_ok(&status.settlement)
            && pending_ok(&status.vault),
        "request #1 not pending for the staged key on both objects: settler {settler:?} \
         vault {vault:?}"
    );
    println!(
        "e2e: rotation pending on both objects (eligible in {} ms)",
        status
            .settlement
            .pending
            .as_ref()
            .map(|p| p.eligible_at_ms.saturating_sub(status.now_ms))
            .unwrap_or(0)
    );

    rotation::submit_cancel(SUI_RPC, sui_key, &targets)
        .await
        .context("cancelling the staged rotation request")?;
    let (settler, vault, status) = rotation_roles(&watcher).await?;
    anyhow::ensure!(
        matches!((settler, vault), (Role::Active, Role::Active))
            && status.settlement.pending.is_none()
            && status.vault.pending.is_none(),
        "cancel left a pending request behind"
    );

    Ok(())
}

/// The drill's second half, run after every full-node-leg assertion has
/// passed: re-requests the rotation (a re-request replaces any pending one
/// and restarts the timelock), then polls until the sequencer's watcher has
/// claimed, adopted, and retired on chain, and requires heights settled
/// AFTER the swap to land under the new authority.
///
/// The claim swaps the block-signing key. The full node follows the rotation
/// from chain data: blocks carry the signer key, and verification anchors it
/// to the registry's rotation state, so the final assertion requires the
/// full node's sync to continue past heights settled after the swap —
/// without any config repoint (cap-rotation.md, K3).
pub async fn run_rotation_drill_finish(
    stack: &FullStack,
    sui_key: &Ed25519PrivateKey,
    package_id: &str,
    vault_id: &str,
) -> Result<()> {
    let registry_id = wait_for_config_id(stack, "sui", "registry_id").await?;
    let (watcher, staged_addr, targets, ops) =
        rotation_drill_parts(stack, sui_key, package_id, vault_id).await?;
    let mut journal = String::new();

    rotation::submit_request(
        SUI_RPC,
        sui_key,
        &targets,
        &ops,
        staged_addr,
        rotation::MIN_DELAY_MS,
    )
    .await
    .context("re-staging the rotation request")?;
    journal.push_str("rotation re-requested (timelock restarted at the on-chain minimum)\n");
    println!("e2e: rotation re-requested; waiting out the timelock for the watcher");
    // The claim PTB burns the staged key's gas: a key whose staging transfer
    // vanished mid-run wedges the ladder here for the whole deadline. Verify
    // the funding on chain and heal it before the wait, not after.
    ensure_staged_funded(SUI_RPC, sui_key, staged_addr)
        .await
        .context("verifying the staged rotation key funding")?;
    journal.push_str("staged rotation key funding verified on chain\n");

    // The watcher polls every 30 s and executes one step per poll
    // (claim PTB → signer swap → retire PTB one quiet interval later), so
    // the full ladder needs the timelock plus a few polls. The sequencer
    // must stay up throughout: a claim on a dead sequencer only lands after
    // a restart, which is itself the crash-role-resume behavior the watcher
    // documents — but this drill requires the live path.
    let deadline = Instant::now() + Duration::from_secs(1080);
    let mut adopt_seen = false;
    let swapped = loop {
        if stack.podseq_exited() {
            stack.dump_logs();
            bail!("podseq container exited during the rotation drill; see logs above");
        }
        let (settler, vault, status) = rotation_roles(&watcher).await?;
        let ladder_done = matches!(
            (settler.clone(), vault.clone()),
            (Role::StagedIsAuthority, Role::StagedIsAuthority)
        ) && status.settlement.prev.is_none()
            && status.vault.prev.is_none();
        if matches!(
            (settler.clone(), vault.clone()),
            (Role::Adopt { .. }, Role::Adopt { .. })
        ) && !adopt_seen
        {
            adopt_seen = true;
            journal.push_str("claim observed: authority flipped, grace window live\n");
            println!("e2e: rotation claim observed on chain");
        }
        if ladder_done {
            journal.push_str("retire observed: previous authority removed on both objects\n");
            break status;
        }
        if Instant::now() >= deadline {
            stack.dump_logs();
            bail!(
                "rotation ladder never completed: settler {settler:?} vault {vault:?} \
                 (adopt seen: {adopt_seen})"
            );
        }
        tokio::time::sleep(Duration::from_secs(15)).await;
    };
    anyhow::ensure!(
        swapped.settlement.authority == staged_addr && swapped.vault.authority == staged_addr,
        "rotation states agree on neither staged key after the ladder"
    );

    // Settlement continuity: heights settled after the swap must reach the
    // chain — the contract accepted the new authority's settle calls, so the
    // swapped signer carried production through the transition.
    let before = latest_height(SUI_RPC, &registry_id)
        .await
        .context("reading the settled height after the swap")?;
    let table = table_uid(SUI_RPC, &registry_id)
        .await
        .context("reading the commitments table")?;
    let target = before + 5;
    // The post-swap wait must ride out testnet accumulator contention: the
    // shared settle object gets locked by concurrent mainnet traffic for
    // minutes at a stretch (the 12-31 PR runs saw ~6 min of continuous
    // "already locked by a different transaction" retries), so this window
    // is generous — 10 minutes, polled every 5 s.
    let continuity_deadline = Instant::now() + Duration::from_secs(600);
    loop {
        match sui_query_retrying(|| async {
            commitment_at(SUI_RPC, &table, target)
                .await
                .map_err(anyhow::Error::from)
        })
        .await
        {
            Ok(Some(_)) => break,
            Ok(None) => {}
            Err(e) => eprintln!("e2e: commitment_at RPC error (retrying): {e}"),
        }
        if stack.podseq_exited() {
            stack.dump_logs();
            bail!("podseq container exited before post-adopt settles landed; see logs above");
        }
        if Instant::now() >= continuity_deadline {
            stack.dump_logs();
            bail!("no settle past height {target} after the key swap; settlement did not continue");
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    journal.push_str(&format!(
        "settlement continued under the staged key: height {target} settled on chain\n"
    ));
    println!("e2e: post-swap settle landed at height {target}");

    // Full-node continuity: blocks settled after the swap carry the new
    // signer key. The full node anchors the carried key to the registry's
    // rotation state, so its applied height must advance past `target`
    // without any config repoint — the K3 acceptance signal for the whole
    // rotation-follow slice.
    let metrics_http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    let sync_deadline = Instant::now() + Duration::from_secs(240);
    loop {
        let applied = full_node_gauge(&metrics_http, stack, "podseq_block_height")
            .await
            .context("scraping the full node's applied block height")?
            .unwrap_or(0);
        if applied >= target as i64 {
            break;
        }
        if stack.podseq_exited() {
            stack.dump_logs();
            bail!(
                "podseq container exited while waiting for the full node to sync through the swap"
            );
        }
        if Instant::now() >= sync_deadline {
            stack.dump_logs();
            bail!(
                "full node never applied past height {target} after the key swap — \
                 carried-key verification failed"
            );
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    journal.push_str(&format!(
        "full node synced through the swap: applied height reached {target}\n"
    ));
    println!("e2e: full node followed the rotation, applied past height {target}");

    let _ = write_evidence(
        &resolve_log_dir(stack.project_name()),
        "rotation-drill-journal.txt",
        &journal,
    );
    Ok(())
}

// ---------- Full-node halt drill (K2/K3) ----------

/// The full-node halt drill (K3: deadline verification exercised against a
/// deliberately misbehaving settle path — a drill, not just fuzz).
///
/// Drives [`halt_drill_steps`], writing the step journal and the drill
/// containers' logs to the evidence dir whether the drill passes or fails.
pub async fn run_full_node_halt_drill(
    stack: &FullStack,
    sui_key: &Ed25519PrivateKey,
    package_id: &str,
) -> Result<()> {
    let mut journal = String::from("full-node halt drill\n");
    let result = halt_drill_steps(stack, sui_key, package_id, &mut journal).await;
    if let Err(e) = &result {
        journal.push_str(&format!("\nFAILED: {e:#}\n"));
    }
    let _ = write_evidence(
        &resolve_log_dir(stack.project_name()),
        "full-node-halt-drill.txt",
        &format!(
            "{journal}\n\n--- drill logs (podseq, podseq-full, reth-full) ---\n{}",
            stack.halt_drill_logs()
        ),
    );
    result
}

/// The drill steps, in order:
///
/// 1. Bring up the full-node leg (a second podseq in mode="full" against its
///    own Reth) and require an Active verdict: the monitor reads the live
///    inbox from Sui alone.
/// 2. Narrow the inclusion window to the 60 s minimum through
///    `settlement::request_window_change` — the `OpsCap` gate the hot
///    sequencer key cannot pass; a narrowing applies in the transaction that
///    sets it.
/// 3. Submit a forced entry, then stop the sequencer so its inclusion can
///    never be recorded. This is the deliberately misbehaving settle path:
///    settlement simply stops.
/// 4. Require the Halted verdict (2) and a rising overdue depth: the full
///    node confirms the halt from chain data alone.
/// 5. Restart the sequencer. Crash recovery plus late inclusion must
///    self-heal: verdict Active (1), the settle cursor pruned past the
///    entry, and the full node's sync resumed (its settlement-height gauge
///    advancing past the frozen value).
pub async fn halt_drill_steps(
    stack: &FullStack,
    sui_key: &Ed25519PrivateKey,
    package_id: &str,
    journal: &mut String,
) -> Result<()> {
    let registry_id = wait_for_config_id(stack, "sui", "registry_id").await?;
    let inbox_id = wait_for_config_id(stack, "sui", "inbox_id").await?;
    let ops_cap_id = wait_for_config_id(stack, "sui", "ops_cap_id").await?;
    let inbox: sui_sdk_types::Address = inbox_id.parse().context("parsing the inbox id")?;

    // The full node verifies block signatures, so it needs the sequencer's
    // public key — the same funded key signs blocks in this stack. Display
    // and FromStr are paired implementations, so the rendered string parses
    // back exactly.
    let sequencer_pubkey = sui_key.public_key().to_string();

    stack
        .write_full_node_config(&full_node_config_toml(
            walrus::e2e_walrus_config(),
            SUI_RPC,
            package_id,
            &registry_id,
            &inbox_id,
            &sequencer_pubkey,
        ))
        .context("rendering the full-node config")?;
    stack
        .up_full_node()
        .await
        .context("bringing up the full-node leg")?;
    journal.push_str("full-node leg up (reth-full + podseq-full)\n");

    let metrics_http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;

    let initial_overdue =
        wait_for_full_node_status(&metrics_http, stack, 1, Duration::from_secs(240))
            .await
            .context("full node never reported an Active deadline verdict")?;
    journal.push_str(&format!(
        "verdict Active (overdue {initial_overdue} s) before the drill\n"
    ));
    println!("e2e: full node verifying deadlines (verdict Active)");

    narrow_inclusion_window(sui_key, package_id, &registry_id, &inbox_id, &ops_cap_id).await?;
    journal.push_str("inclusion window narrowed to 60000 ms (request_window_change)\n");
    println!("e2e: inclusion window narrowed to the 60 s minimum");

    let halt_bytes: Vec<u8> = vec![0xde, 0xad, 0xc0, 0xde];
    let submit_targets = podseq_sui::inbox::SubmitTargets {
        package: package_id.parse().context("parsing the package id")?,
        inbox,
    };
    submit_to_inbox_with_retry(sui_key, &submit_targets, &halt_bytes, "halt-drill bytes").await?;
    println!("e2e: halt-drill bytes submitted; stopping the sequencer");
    let stopped_at = Instant::now();
    stack
        .stop_sequencer()
        .await
        .context("stopping the sequencer")?;
    journal.push_str("sequencer stopped (settle path deliberately halted)\n");

    let overdue = wait_for_full_node_status(&metrics_http, stack, 2, Duration::from_secs(300))
        .await
        .context("full node never confirmed the halt")?;
    println!(
        "e2e: halt confirmed by the full node after {} s (overdue depth {overdue} s)",
        stopped_at.elapsed().as_secs()
    );
    journal.push_str(&format!(
        "halt verdict after {} s (overdue depth {overdue} s)\n",
        stopped_at.elapsed().as_secs()
    ));

    // Everything frozen that recovery must prove unfrozen: the settled
    // height (no settles while the sequencer is down) and the on-chain
    // inclusion cursor.
    let frozen_height = full_node_gauge(&metrics_http, stack, "podseq_settlement_height")
        .await?
        .unwrap_or(0);
    let reader = podseq_sui::inbox::InboxReader::new(
        podseq_sui::inbox::SuiInboxTransport::new(SUI_RPC),
        inbox,
    );
    let cursor_before =
        sui_query_retrying(|| async { reader.status().await.context("reading the inbox status") })
            .await?
            .included_count;

    stack
        .start_sequencer()
        .await
        .context("restarting the sequencer")?;
    println!("e2e: sequencer restarted; waiting for recovery");
    journal.push_str(&format!(
        "sequencer restarted (frozen height {frozen_height}, cursor {cursor_before})\n"
    ));

    let recovery = wait_for_recovery(
        &metrics_http,
        stack,
        &reader,
        cursor_before,
        frozen_height,
        Duration::from_secs(480),
    )
    .await
    .context("full node never observed the recovery")?;
    println!("e2e: recovery observed: {recovery}");
    journal.push_str(&format!("recovery: {recovery}\n"));
    Ok(())
}

/// One scrape of a gauge off the full node's metrics endpoint.
pub async fn full_node_gauge(
    http: &reqwest::Client,
    stack: &FullStack,
    name: &str,
) -> Result<Option<i64>> {
    let text = http
        .get(stack.full_node_metrics_url())
        .send()
        .await
        .context("fetching full-node metrics")?
        .error_for_status()
        .context("full-node metrics endpoint returned an error")?
        .text()
        .await
        .context("reading the full-node metrics body")?;
    Ok(parse_prom_gauge(&text, name))
}

/// Polls the full node's metrics until `podseq_deadline_status` reads
/// `want`, returning the overdue depth observed at that moment. Scrape
/// failures are retried (the container may still be booting); the timeout
/// carries the last observed verdict and the drill logs.
pub async fn wait_for_full_node_status(
    http: &reqwest::Client,
    stack: &FullStack,
    want: i64,
    timeout: Duration,
) -> Result<i64> {
    let deadline = Instant::now() + timeout;
    let mut last: Option<i64> = None;
    loop {
        match full_node_gauge(http, stack, "podseq_deadline_status").await {
            Ok(v) => last = v,
            Err(e) => eprintln!("e2e: full-node metrics scrape failed: {e}"),
        }
        if last == Some(want) {
            let overdue = full_node_gauge(http, stack, "podseq_deadline_overdue_seconds")
                .await?
                .unwrap_or(0);
            return Ok(overdue);
        }
        if Instant::now() >= deadline {
            anyhow::bail!(
                "timeout waiting for podseq_deadline_status = {want} (last observed: {last:?}); \
                 drill logs follow:\n{}",
                stack.halt_drill_logs()
            );
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Waits for the recovery triple: verdict back to Active, the on-chain
/// inclusion cursor pruned past `cursor_before`, and the full node's
/// settlement-height gauge advancing past `frozen_height` (its sync resumed,
/// not just its verdict). Returns a one-line summary for the journal.
pub async fn wait_for_recovery(
    http: &reqwest::Client,
    stack: &FullStack,
    reader: &podseq_sui::inbox::InboxReader<podseq_sui::inbox::SuiInboxTransport>,
    cursor_before: u64,
    frozen_height: i64,
    timeout: Duration,
) -> Result<String> {
    let deadline = Instant::now() + timeout;
    loop {
        let status = full_node_gauge(http, stack, "podseq_deadline_status")
            .await
            .ok()
            .flatten();
        let height = full_node_gauge(http, stack, "podseq_settlement_height")
            .await
            .ok()
            .flatten();
        let cursor = sui_query_retrying(|| async {
            reader.status().await.context("reading the inbox status")
        })
        .await
        .ok()
        .map(|s| s.included_count);

        if status == Some(1)
            && cursor.is_some_and(|c| c > cursor_before)
            && height.is_some_and(|h| h > frozen_height)
        {
            return Ok(format!(
                "verdict Active, cursor {cursor_before} -> {}, settlement height {frozen_height} -> {}",
                cursor.unwrap(),
                height.unwrap()
            ));
        }
        if Instant::now() >= deadline {
            anyhow::bail!(
                "recovery not observed (status {status:?}, cursor {cursor:?} vs {cursor_before}, \
                 height {height:?} vs {frozen_height}); drill logs follow:\n{}",
                stack.halt_drill_logs()
            );
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

// ---------- Sui-side drill helpers ----------

/// Narrows the inclusion window to the 60 s minimum via
/// `settlement::request_window_change`, driven by the deployer key holding
/// the minted `OpsCap` — the cold-custody authority the hot sequencer key
/// cannot bypass. Same rebuild-and-retry shape as the bridge deposit: the
/// funded key's gas coin races settlement's ongoing commits.
pub async fn narrow_inclusion_window(
    key: &Ed25519PrivateKey,
    package_id: &str,
    registry_id: &str,
    inbox_id: &str,
    ops_cap_id: &str,
) -> Result<()> {
    use sui_rpc::proto::sui::rpc::v2::ExecuteTransactionRequest;

    let sender = key.public_key().derive_address();
    let mut rpc = sui_rpc::Client::new(SUI_RPC).map_err(|e| anyhow!("sui rpc: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut backoff = Duration::from_millis(500);
    loop {
        let mut builder = TransactionBuilder::new();
        let registry = builder.object(ObjectInput::new(
            registry_id.parse().context("parsing the registry id")?,
        ));
        let inbox = builder.object(ObjectInput::new(
            inbox_id.parse().context("parsing the inbox id")?,
        ));
        let clock = builder.object(ObjectInput::new(podseq_sui::deadline::SUI_CLOCK_ID));
        let window = builder.pure(&60_000u64);
        let delay = builder.pure(&0u64);
        let ops = builder.object(ObjectInput::new(
            ops_cap_id.parse().context("parsing the ops cap id")?,
        ));
        builder.move_call(
            Function::new(
                package_id.parse().context("parsing the package id")?,
                Identifier::new("settlement").map_err(|e| anyhow!("{e}"))?,
                Identifier::new("request_window_change").map_err(|e| anyhow!("{e}"))?,
            ),
            vec![registry, inbox, clock, window, delay, ops],
        );
        builder.set_sender(sender);

        let attempt = async {
            let tx = builder
                .build(&mut rpc)
                .await
                .map_err(|e| anyhow!("build: {e}"))?;
            let signature = key
                .sign_transaction(&tx)
                .map_err(|e| anyhow!("sign: {e}"))?;
            let response = rpc
                .execute_transaction_and_wait_for_checkpoint(
                    ExecuteTransactionRequest::new(tx.into())
                        .with_signatures(vec![signature.into()]),
                    Duration::from_secs(30),
                )
                .await
                .map_err(|e| anyhow!("execute: {e}"))?;
            Ok::<_, anyhow::Error>(response.into_inner())
        };

        match attempt.await {
            Ok(response) => {
                let status = response.transaction().effects().status().clone();
                if !status.success() {
                    bail!(
                        "window narrowing failed: {}",
                        status.error().description.clone().unwrap_or_default()
                    );
                }
                return Ok(());
            }
            Err(e) => {
                let msg = format!("{e}");
                let object_conflict = msg.contains("unavailable for consumption")
                    || msg.contains("already locked by a different transaction")
                    || msg.contains("ObjectDeleted")
                    || msg.contains("could not find the referenced object")
                    || msg.contains("provided version doesn't match");
                if !object_conflict || Instant::now() >= deadline {
                    return Err(e).context("narrowing the inclusion window");
                }
                eprintln!("e2e: window narrowing retrying (object conflict): {msg}");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(1));
            }
        }
    }
}

/// Submits raw bytes to the Sui inbox, retrying like the bridge deposit: the
/// funded key's gas coin races settlement's ongoing commits, and a lost race
/// consumes no inbox nonce, so a rebuild-and-retry is safe.
pub async fn submit_to_inbox_with_retry(
    sui_key: &Ed25519PrivateKey,
    submit_targets: &podseq_sui::inbox::SubmitTargets,
    bytes: &[u8],
    label: &str,
) -> Result<()> {
    let submit_deadline = Instant::now() + Duration::from_secs(120);
    let mut submit_backoff = Duration::from_millis(500);
    loop {
        match podseq_sui::inbox::submit_forced_tx(SUI_RPC, sui_key, submit_targets, bytes).await {
            Ok(()) => return Ok(()),
            Err(e) if Instant::now() < submit_deadline => {
                eprintln!("e2e: {label} submit retrying: {e}");
                tokio::time::sleep(submit_backoff).await;
                submit_backoff = (submit_backoff * 2).min(Duration::from_secs(10));
            }
            Err(e) => return Err(e).context(format!("submitting the {label} to the Sui inbox")),
        }
    }
}

/// Runs a read-only Sui query with retry. These calls race no transaction,
/// but the gRPC endpoint hiccups intermittently; a single failure would waste
/// the whole run.
pub async fn sui_query_retrying<F, Fut, T>(op: F) -> Result<T>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<T, anyhow::Error>>,
{
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut backoff = Duration::from_secs(1);
    loop {
        match op().await {
            Ok(v) => return Ok(v),
            Err(e) if Instant::now() < deadline => {
                eprintln!("e2e: sui query retrying: {e}");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(10));
            }
            Err(e) => return Err(e),
        }
    }
}

/// Polls the config for an object id podseq writes back.
pub async fn wait_for_config_id(stack: &FullStack, section: &str, key: &str) -> Result<String> {
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
        if stack.podseq_exited() {
            stack.dump_logs();
            bail!("podseq exited before writing {section}.{key}");
        }
        if let Some(id) = stack.read_config_string(section, key)? {
            if id.starts_with("0x") && id.len() == 66 {
                return Ok(id);
            }
        }
        if Instant::now() >= deadline {
            stack.dump_logs();
            bail!("timeout waiting for {section}.{key} in config");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

// ---------- Staged-key funding (K4) ----------

/// The missing top-up when `balance_mist` is under the staged-key funding
/// floor, `None` when the key holds the full funding. The staged key pays the
/// watcher's claim and retire PTBs, so anything short wedges the drill's
/// whole deadline on a broke key.
fn staged_funding_shortfall(balance_mist: u64) -> Option<u64> {
    (run_budget::STAGED_KEY_FUNDING_MIST > balance_mist)
        .then(|| run_budget::STAGED_KEY_FUNDING_MIST - balance_mist)
}

/// Tops the staged key up to the funding floor when its on-chain balance is
/// short, retrying through transient failures. A transfer from the operator
/// key races the sequencer's own settle txs on the address-balance ledger:
/// Sui rejects one of two concurrent same-sender withdrawals with
/// `InsufficientFundsForWithdraw` (the address-balance gas error behind the
/// 2026-05 mainnet halts) and the node settles every ~2 s with the same key —
/// so the funding must verify-then-retry, never abort on the first race, and
/// the drill must not burn its deadline discovering a missing transfer
/// through the watcher (the 2026-12-24 scheduled run died exactly there).
async fn ensure_staged_funded(
    rpc_url: &str,
    operator_key: &Ed25519PrivateKey,
    staged_addr: Address,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut backoff = Duration::from_secs(2);
    loop {
        let balance = sui_query_retrying(|| {
            let owner = staged_addr.to_string();
            async move {
                sui_balance(rpc_url, &owner)
                    .await
                    .map_err(anyhow::Error::from)
            }
        })
        .await
        .context("reading the staged rotation key balance")?;
        let Some(shortfall) = staged_funding_shortfall(balance) else {
            return Ok(());
        };
        println!(
            "e2e: staged rotation key {staged_addr} holds {balance} MIST, {shortfall} short; funding"
        );
        match walrus::transfer_sui_from_operator(rpc_url, operator_key, staged_addr, shortfall)
            .await
        {
            Ok(()) => {}
            Err(e) if Instant::now() < deadline => {
                eprintln!("e2e: staged rotation key funding retrying: {e:#}");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(10));
            }
            Err(e) => return Err(e).context("funding the staged rotation key"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staged_funding_shortfall_tops_up_to_the_full_funding() {
        assert_eq!(
            staged_funding_shortfall(0),
            Some(run_budget::STAGED_KEY_FUNDING_MIST),
            "an empty staged key needs the full funding"
        );
        assert_eq!(
            staged_funding_shortfall(run_budget::STAGED_KEY_FUNDING_MIST),
            None,
            "a funded staged key needs nothing"
        );
        assert_eq!(
            staged_funding_shortfall(run_budget::STAGED_KEY_FUNDING_MIST - 1),
            Some(1),
            "one MIST short is one MIST of shortfall"
        );
        assert_eq!(
            staged_funding_shortfall(run_budget::STAGED_KEY_FUNDING_MIST + 1),
            None,
            "over-funded is fine"
        );
    }
}
