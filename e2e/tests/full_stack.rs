//! Full-stack e2e: real `podseq` binary + Reth + a self-hosted Walrus daemon,
//! against public Sui testnet.
//!
//! Verifies the production binary, end to end:
//!   - podseq produces blocks (Reth `eth_blockNumber` advances).
//!   - A user tx we send lands on Reth.
//!   - podseq settles on Sui: `latest_height` advances past 0.
//!   - The Walrus blob for a settled height decodes to a block at that height.
//!
//! Skips itself when no funded Sui key is available (CI secret `SUI_SIGNER_KEY`
//! or `docker/secrets/sui.key` locally). Slow: real Sui checkpoint latency +
//! Walrus publication + the daemon wallet funding (faucet PoW rounds), several
//! minutes end-to-end.

use std::str::FromStr;
use std::time::{Duration, Instant};

use alloy_consensus::{TxEip1559, TypedTransaction};
use alloy_eips::eip2718::Encodable2718;
use alloy_network::TxSigner;
use alloy_primitives::{Address, TxKind, U256};
use alloy_signer_local::PrivateKeySigner;
use anyhow::{anyhow, bail, Context, Result};
use podseq_core::Block;
use podseq_e2e::abi::{
    encode_adopt_bridge, encode_bridge_initialize, encode_create_bridge, encode_factory_initialize,
    selector,
};
use podseq_e2e::carrier::carried_log_entry_matches;
use podseq_e2e::eth::{
    eth_balance_of, eth_call_address, eth_call_bool, eth_chain_id, eth_gas_price,
    eth_get_transaction_count, rpc_call,
};
use podseq_e2e::monitoring::{watch_alerts, Monitor};
use podseq_e2e::run_budget;
use podseq_e2e::{
    da_leg_summary, require_docker, resolve_log_dir, sui_signer_key as sui_signer_key_str,
    write_evidence, FullStack, BRIDGE_FACTORY, BRIDGE_TOKEN_PREDEPLOY, CARRIER_PREDEPLOY,
    GENESIS_ADDRESS, GENESIS_PKEY, SETTLE_FIRST_WAIT,
};
use podseq_sui::{
    settlement::{commitment_at, latest_height, sui_balance, table_uid},
    Client as SuiClient, Config as SuiConfig,
};
use sui_crypto::ed25519::Ed25519PrivateKey;
use sui_crypto::SuiSigner;
use sui_sdk_types::Address as SuiAddress;
use sui_sdk_types::Identifier;
use sui_sdk_types::StructTag;
use sui_sdk_types::TypeTag;
use sui_transaction_builder::{Function, ObjectInput, TransactionBuilder};

use podseq_e2e::drills::{
    run_full_node_halt_drill, run_rotation_drill_finish, run_rotation_drill_stage,
    submit_to_inbox_with_retry, sui_query_retrying, wait_for_config_id, SUI_RPC,
};

const RPC_PORT: u16 = 18745;
const ENGINE_PORT: u16 = 18751;
const WALRUS_PORT: u16 = 18761;

/// SUI coin type bridged by the test.
const COIN_TYPE: &str = "0x2::sui::SUI";
/// Amount deposited and then withdrawn back, in MIST (0.01 SUI).
const BRIDGE_AMOUNT: u64 = 10_000_000;

/// The relayer-kill drill's release recipient: a fixed, never-funded address,
/// so its SUI balance moves only when a release lands — the exactly-once
/// probe.
const DRILL_RELEASE_RECIPIENT: [u8; 32] = [0x5e; 32];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_stack_produces_settles_and_serves_blobs() -> Result<()> {
    require_docker();

    // Preflight: one run costs the measured course in `podseq_e2e::run_budget`
    // (the deploy publish alone budgets 1.254 SUI). The funded key drains
    // across runs; refill to the run budget up front instead of starving the
    // deploy into a 15-minute retry loop.
    preflight_sui_balance().await?;

    let stack = FullStack::start(RPC_PORT, ENGINE_PORT, WALRUS_PORT)
        .await
        .context("starting full stack")?;

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    let rpc_url = stack.ports().rpc_url();

    // podseq auto-deploys settlement on first start, which takes real Sui gas +
    // checkpoint latency. Wait for the deploy to finish by polling the config
    // file for the registry_id (podseq writes it back after auto-deploy).
    let registry_id = {
        let deadline = Instant::now() + Duration::from_secs(300);
        let id = loop {
            if stack.podseq_exited() {
                stack.dump_logs();
                bail!("podseq container exited before settling; see logs above");
            }
            if let Some(id) = stack.read_config_string("sui", "registry_id")? {
                if id.starts_with("0x") && id.len() == 66 {
                    break id;
                }
            }
            if Instant::now() >= deadline {
                stack.dump_logs();
                bail!("timeout waiting for settlement auto-deploy (no registry_id in config)");
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        };
        println!("e2e: registry_id = {id}");
        id
    };

    // 1. podseq is producing: Reth height advances past 0.
    let produced_height =
        wait_for_height(&stack, &http, &rpc_url, 1, Duration::from_secs(60)).await?;
    println!("e2e: podseq produced up to height {produced_height}");

    // 2. A user tx lands on Reth. Send a 1-wei self-transfer from the funded
    //    genesis account; assert the receipt appears within a minute.
    let signer = PrivateKeySigner::from_str(GENESIS_PKEY)?;
    let from: Address = GENESIS_ADDRESS.parse()?;
    let chain_id = eth_chain_id(&http, &rpc_url).await?;
    let nonce = eth_get_transaction_count(&http, &rpc_url, from).await?;
    let tx_hash = send_self_transfer(&http, &rpc_url, &signer, from, chain_id, nonce).await?;
    println!("e2e: sent user tx {tx_hash}");

    let receipt_deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if Instant::now() >= receipt_deadline {
            stack.dump_logs();
            bail!("user tx {tx_hash} was never included");
        }
        if let Some(receipt) = eth_get_transaction_receipt(&http, &rpc_url, &tx_hash).await? {
            if receipt.get("status").is_some() {
                println!("e2e: user tx included");
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    // 3. Settlement advances on Sui: latest_height moves past 0.
    //    Dumps the podseq logs on timeout: a stalled settle is either a node
    //    error (WARN retry loop shows the Sui failure), a gate hold (WARN
    //    "settlement paused"), or the DA publisher stuck in a walrus store
    //    window — the bail message carries the DA-leg summary so the three
    //    are distinguishable without digging compose logs.
    let settled = wait_for_settlement(&stack, &registry_id, SETTLE_FIRST_WAIT).await?;
    println!("e2e: settlement at height {settled}");

    // 4. Walrus blob for a settled height is retrievable and decodes to a block
    //    at that height. Proves DA + settlement are coherent end to end.
    let table = sui_query_retrying(|| async {
        table_uid(SUI_RPC, &registry_id)
            .await
            .map_err(|e| anyhow!("table_uid: {e}"))
    })
    .await?;
    let blob_id = sui_query_retrying(|| async {
        commitment_at(SUI_RPC, &table, settled)
            .await
            .map_err(|e| anyhow!("commitment_at: {e}"))
    })
    .await?
    .with_context(|| format!("commitment_at returned None for settled height {settled}"))?;

    let sui_client = SuiClient::new(SuiConfig {
        aggregator_url: stack.walrus_url(),
        ..SuiConfig::default()
    })?;
    // Walrus aggregators are eventually consistent and intermittently flaky;
    // the blob was published seconds ago. Retry transport errors and
    // transient read failures instead of failing a 10-minute run on a single
    // hiccup.
    let blocks: Vec<Block> = fetch_blob_retrying(&sui_client, &blob_id, Duration::from_secs(120))
        .await
        .context("fetching blob from Walrus")?;
    let matching = blocks
        .iter()
        .find(|b| b.header.height == settled)
        .with_context(|| {
            format!(
                "settled height {settled} not in blob ({} blocks)",
                blocks.len()
            )
        })?;
    assert!(
        matching.signature.is_some(),
        "settled block must carry a sequencer signature"
    );
    println!("e2e: blob for height {settled} fetched and decoded");

    // ---- Bridge (both directions) ----
    // Settlement is already deployed; the bridge vault auto-inits from the same
    // package. Reusing the running stack avoids a second settlement deploy
    // (which would double the SUI gas cost).
    let package_id = wait_for_config_id(&stack, "sui", "settlement_package_id").await?;
    let vault_id = wait_for_config_id(&stack, "bridge", "vault_id").await?;
    println!("e2e: bridge vault = {vault_id}");

    let relayer_signer = load_relayer_signer(stack.relayer_key_path())?;
    let relayer_addr = relayer_signer.address();
    println!("e2e: relayer evm address = {relayer_addr}");

    // Fund the relayer from the genesis account, then initialize the L2 Bridge.
    fund_relayer(&http, &rpc_url, relayer_addr, chain_id).await?;
    println!("e2e: relayer funded");
    bootstrap_l2_bridge(&http, &rpc_url, &relayer_signer, chain_id).await?;
    println!("e2e: factory initialized, predeployed SUI token adopted");
    wait_for_relayer_ready(&http, &rpc_url, BRIDGE_FACTORY, relayer_addr).await?;
    println!("e2e: relayer is relaying");

    // Load the Sui signer to submit the deposit.
    let sui_key = sui_signer_key()?;
    let sender = sui_key.public_key().derive_address();
    let l2_recipient: [u8; 20] = GENESIS_ADDRESS.parse::<Address>()?.into();

    // Direction 1: Sui deposit → L2 mint.
    let balance_before =
        eth_balance_of(&http, &rpc_url, BRIDGE_TOKEN_PREDEPLOY, GENESIS_ADDRESS).await?;
    sui_deposit(
        &sui_key,
        sender,
        &package_id,
        &vault_id,
        l2_recipient,
        BRIDGE_AMOUNT,
    )
    .await?;
    println!("e2e: deposited {BRIDGE_AMOUNT} MIST on Sui");
    if wait_for_l2_balance(
        &http,
        &rpc_url,
        BRIDGE_TOKEN_PREDEPLOY,
        GENESIS_ADDRESS,
        balance_before + BRIDGE_AMOUNT,
        Duration::from_secs(180),
    )
    .await
    .is_err()
    {
        stack.dump_logs();
        bail!("mint not observed on L2 after deposit; see podseq logs above");
    }
    println!("e2e: mint observed on L2");

    // Direction 2: L2 burn → Sui release.
    let sui_recipient_bytes = sender.into_inner();
    let reserve_before =
        sui_query_retrying(|| async { sui_vault_withdraw_nonce(&vault_id).await }).await?;
    initiate_withdrawal(
        &http,
        &rpc_url,
        &signer,
        BRIDGE_TOKEN_PREDEPLOY,
        chain_id,
        sui_recipient_bytes,
        BRIDGE_AMOUNT,
    )
    .await?;
    println!("e2e: burn initiated on L2");
    if wait_for_sui_release(&vault_id, reserve_before, Duration::from_secs(180))
        .await
        .is_err()
    {
        stack.dump_logs();
        bail!("Sui release not observed after burn; see podseq logs above");
    }
    println!("e2e: withdrawal released on Sui");

    // ---- Force inclusion: the K1 escape hatch, end to end ----
    run_forced_inclusion_drill(
        &stack,
        &http,
        &rpc_url,
        &signer,
        from,
        chain_id,
        &sui_key,
        &package_id,
    )
    .await
    .context("force-inclusion drill failed")?;
    println!("e2e: forced inclusion recorded end to end");

    // ---- Carrier: un-includable submissions are carried, not fatal ----
    run_carrier_drill(&stack, &http, &rpc_url, &sui_key, &package_id)
        .await
        .context("carrier drill failed")?;
    println!("e2e: un-includable submission carried end to end");

    // ---- Rotation: stage the drill's first request while the run continues ----
    // The request is cancelled again in the same step; its purpose is the
    // ceremony's observable prefix (pending on both objects at the on-chain
    // minimum timelock, then undone by the authority), not an early claim —
    // a claim swaps the block-signing key, and the halt drill's full-node leg
    // pins that key statically.
    run_rotation_drill_stage(&stack, &sui_key, &package_id, &vault_id)
        .await
        .context("rotation drill staging failed")?;
    println!("e2e: rotation staged, cancelled, and re-verifiable on chain");

    // ---- Bounded load phase: the first performance regression gate ----
    // 1-wei transfers at 25 tps for 20 s stress the sequencing path without
    // meaningful gas spend. Every submission must land within the receipt
    // timeout, p95 inclusion latency must stay under 30 s, and included tps
    // must hold above 5 — loose bounds that catch structural regressions.
    eprintln!("e2e: load phase — 25 tps for 20 s");
    let nonce_base = eth_get_transaction_count(&http, &rpc_url, from).await?;
    let report = podseq_e2e::loadgen::run_load(
        &http,
        &rpc_url,
        &signer,
        from,
        chain_id,
        nonce_base,
        25,
        Duration::from_secs(20),
        Duration::from_secs(30),
    )
    .await
    .context("load phase failed")?;
    println!(
        "e2e: load — submitted {} included {} failed {} tps {:.1} p50 {} ms p95 {} ms max {} ms",
        report.submitted,
        report.included,
        report.failed,
        report.included_tps,
        report.latency.p50_ms,
        report.latency.p95_ms,
        report.latency.max_ms
    );
    assert!(
        report.failed == 0,
        "load phase dropped {} submissions",
        report.failed
    );
    assert!(
        report.included as f64 >= 0.8 * report.submitted as f64,
        "load inclusion rate under 80%: {}/{}",
        report.included,
        report.submitted
    );
    assert!(
        report.latency.p95_ms < 30_000,
        "load p95 inclusion latency {} ms over the 30 s bound",
        report.latency.p95_ms
    );
    assert!(
        report.included_tps >= 5.0,
        "included tps {:.1} under the 5 tps floor",
        report.included_tps
    );
    println!("e2e: load phase within bounds");

    // ---- Monitoring + halt drill: the committed alert ruleset evaluated
    // ---- against this live stack while the halt drill runs. Prometheus
    // ---- comes up first and must load every rule clean and scrape the
    // ---- sequencer; the drill's stop window then makes PodseqTargetDown
    // ---- true (the sequencer target goes down) and the full node's
    // ---- deadline verdict at 2 makes PodseqForceInclusionHalt true. The
    // ---- leg asserts both alerts actually reach pending/firing in
    // ---- Prometheus — the rules evaluate on real samples, not just parse.
    stack
        .up_monitoring()
        .await
        .context("bringing up the monitoring leg")?;
    let monitor = Monitor::new(stack.prometheus_url()).context("building the monitor")?;
    monitor
        .wait_ready(Duration::from_secs(120))
        .await
        .context("prometheus never became ready")?;
    let rule_count = monitor
        .wait_rules_healthy(Duration::from_secs(120))
        .await
        .context("the committed alert rules never loaded clean")?;
    println!("e2e: {rule_count} alert rules loaded and evaluating clean");
    monitor
        .wait_targets_up(&["podseq:9090"], Duration::from_secs(120))
        .await
        .context("prometheus never scraped the sequencer target")?;
    println!("e2e: prometheus scraped the sequencer target");

    // The watcher runs alongside the drill and self-terminates above the
    // drill's own worst case (~15 min of internal timeouts), so a hung drill
    // fails through its own budgets and a hung query never blocks the test.
    let (alert_watch, drill) = tokio::join!(
        watch_alerts(&monitor, Duration::from_secs(1500), Duration::from_secs(8)),
        run_full_node_halt_drill(&stack, &sui_key, &package_id),
    );
    drill.context("full-node halt drill failed")?;
    println!("e2e: full node confirmed the halt and the recovery end to end");

    // Recovery unfroze both scrape targets (the sequencer restarted; the
    // full node never stopped) and both drill-made alerts were evaluated.
    monitor
        .wait_targets_up(
            &["podseq:9090", "podseq-full:9464"],
            Duration::from_secs(120),
        )
        .await
        .context("scrape targets never all came back up after recovery")?;
    for alert in ["PodseqTargetDown", "PodseqForceInclusionHalt"] {
        assert!(
            alert_watch.saw(alert),
            "{alert} never reached pending/firing in prometheus during the halt drill; \
             observed: {}",
            alert_watch.summary()
        );
    }
    println!(
        "e2e: alerts observed during the halt drill: {}",
        alert_watch.summary()
    );
    let _ = write_evidence(
        &resolve_log_dir(stack.project_name()),
        "monitoring-journal.txt",
        &format!(
            "monitoring leg\nalert rules loaded clean: {rule_count}\n\
             alerts observed during the halt drill: {}\n",
            alert_watch.summary()
        ),
    );

    // ---- Rotation drill finish: the hot-swap, end to end ----
    // Re-requests the rotation (restarting the minimum timelock), then waits
    // for the sequencer's watcher to claim, adopt, and retire on chain, and
    // requires settlement to continue under the swapped key. Runs after every
    // full-node-leg assertion: the full node verifies block signatures
    // against a statically configured pubkey, so post-adopt blocks stall its
    // sync until that verification follows the chain (the known gap this
    // drill documents in cap-rotation.md).
    run_rotation_drill_finish(&stack, &sui_key, &package_id, &vault_id)
        .await
        .context("rotation drill failed")?;
    println!("e2e: rotation claimed, adopted, retired; settlement continued on the staged key");

    // ---- Relayer kill: crash inside the release/persist window, restart, ----
    // ---- recover exactly once                                             ----
    run_relayer_crash_drill(
        &stack,
        &http,
        &rpc_url,
        &signer,
        chain_id,
        &sui_key,
        sender,
        &package_id,
        &vault_id,
        &registry_id,
    )
    .await
    .context("relayer-kill drill failed")?;
    println!("e2e: relayer crash recovered exactly once; settlement and fresh relay resumed");

    // ---- Mint kill: crash inside the mint/persist window, restart, ----
    // ---- recover by resyncing from the token's mint cursor           ----
    run_mint_crash_drill(
        &stack,
        &http,
        &rpc_url,
        &sui_key,
        sender,
        &package_id,
        &vault_id,
        &registry_id,
    )
    .await
    .context("mint-kill drill failed")?;
    println!("e2e: mint crash recovered by cursor resync; settlement and fresh mint resumed");

    Ok(())
}

/// The force-inclusion drill: signs a normal L2 transfer but hands the raw
/// bytes to the Sui inbox instead of Reth's pool, then requires the escape
/// hatch to work end to end — the sequencer observes the entry via
/// `get_object`, includes the transaction within the window (10 min default),
/// and the settle cursor records the inclusion on Sui.
#[allow(clippy::too_many_arguments)] // test orchestrator threading the already-bound fixture handles
async fn run_forced_inclusion_drill(
    stack: &FullStack,
    http: &reqwest::Client,
    rpc_url: &str,
    signer: &PrivateKeySigner,
    from: Address,
    chain_id: u64,
    sui_key: &Ed25519PrivateKey,
    package_id: &str,
) -> Result<()> {
    let inbox_id = wait_for_config_id(stack, "sui", "inbox_id").await?;
    println!("e2e: force-inclusion inbox = {inbox_id}");

    let forced_nonce = eth_get_transaction_count(http, rpc_url, from).await?;
    let forced = build_self_transfer(http, rpc_url, signer, from, chain_id, forced_nonce).await?;
    println!(
        "e2e: forced tx {} ({} raw bytes), submitting to the inbox",
        forced.hash,
        forced.raw.len()
    );

    // The funded key's gas coin races settlement's ongoing commits (~every
    // 2s): a build can lose the race and fail before execution, consuming no
    // inbox nonce — safe to rebuild and retry (same shape as sui_deposit).
    let submit_targets = podseq_sui::inbox::SubmitTargets {
        package: package_id.parse().context("parsing the package id")?,
        inbox: inbox_id.parse().context("parsing the inbox id")?,
    };
    let submit_deadline = Instant::now() + Duration::from_secs(120);
    let mut submit_backoff = Duration::from_millis(500);
    loop {
        match podseq_sui::inbox::submit_forced_tx(SUI_RPC, sui_key, &submit_targets, &forced.raw)
            .await
        {
            Ok(()) => break,
            Err(e) if Instant::now() < submit_deadline => {
                eprintln!("e2e: forced-tx submit retrying: {e}");
                tokio::time::sleep(submit_backoff).await;
                submit_backoff = (submit_backoff * 2).min(Duration::from_secs(10));
            }
            Err(e) => return Err(e).context("submitting the forced tx to the Sui inbox"),
        }
    }
    println!("e2e: forced tx submitted to the Sui inbox");

    wait_for_receipt(http, rpc_url, &forced.hash, Duration::from_secs(180))
        .await
        .context("forced tx never reached an L2 block within the window")?;
    println!("e2e: forced tx included on L2 within the window");

    wait_for_inbox_inclusion(&inbox_id, 1, Duration::from_secs(240))
        .await
        .context("reading the on-chain inbox cursor")?;
    println!("e2e: settle cursor recorded the forced inclusion on Sui");

    Ok(())
}

/// The carrier drill: submits bytes the pool can never include raw (they
/// decode to nothing), then requires the sequencer to carry them — the
/// `Carried` log on the genesis predeploy records the exact bytes, and the
/// settle cursor records the inclusion on Sui. End-to-end proof that an
/// un-includable submission is on-chain record instead of a griefing halt.
async fn run_carrier_drill(
    stack: &FullStack,
    http: &reqwest::Client,
    rpc_url: &str,
    sui_key: &Ed25519PrivateKey,
    package_id: &str,
) -> Result<()> {
    let inbox_id = wait_for_config_id(stack, "sui", "inbox_id").await?;
    let inbox: sui_sdk_types::Address = inbox_id.parse().context("parsing the inbox id")?;
    let submit_targets = podseq_sui::inbox::SubmitTargets {
        package: package_id.parse().context("parsing the package id")?,
        inbox: inbox_id.parse().context("parsing the inbox id")?,
    };

    // Not a valid transaction envelope: no RLP list head, no known type byte.
    // The pool must refuse these raw; without the carrier their deadline
    // would halt the chain.
    let garbage: Vec<u8> = vec![0xde, 0xad, 0xbe, 0xef];
    submit_to_inbox_with_retry(sui_key, &submit_targets, &garbage, "un-includable bytes").await?;
    println!("e2e: un-includable bytes submitted to the Sui inbox");

    let reader = podseq_sui::inbox::InboxReader::new(
        podseq_sui::inbox::SuiInboxTransport::new(SUI_RPC),
        inbox,
    );
    let baseline =
        sui_query_retrying(|| async { reader.status().await.context("reading the inbox status") })
            .await?
            .included_count;

    wait_for_inbox_inclusion(&inbox_id, baseline + 1, Duration::from_secs(300))
        .await
        .context("the settle cursor never recorded the carried submission")?;
    println!("e2e: settle cursor recorded the carrier's inclusion on Sui");

    wait_for_carried_log(http, rpc_url, &garbage, Duration::from_secs(120)).await?;
    println!("e2e: Carried log recorded the exact bytes on L2");

    Ok(())
}

/// Polls the carrier predeploy's logs until a `Carried` log records exactly
/// `expected` — the L2-side proof the sequencer carried this submission.
/// The bail names what was scanned so a mismatch diagnoses itself.
async fn wait_for_carried_log(
    http: &reqwest::Client,
    rpc_url: &str,
    expected: &[u8],
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let mut scanned = 0usize;
    let mut carried_topic = 0usize;
    loop {
        if Instant::now() >= deadline {
            bail!(
                "no Carried log recorded the submitted bytes in {timeout:?}: \
                 {scanned} predeploy logs scanned, {carried_topic} with the Carried topic"
            );
        }
        match rpc_call::<serde_json::Value>(
            http,
            rpc_url,
            "eth_getLogs",
            vec![serde_json::json!({
                "address": CARRIER_PREDEPLOY,
                "fromBlock": "0x0",
                "toBlock": "latest",
            })],
        )
        .await
        {
            Ok(serde_json::Value::Array(entries)) => {
                for entry in &entries {
                    scanned += 1;
                    let (data_matched, carried_topic_entry) =
                        carried_log_entry_matches(entry, expected);
                    if data_matched {
                        return Ok(());
                    }
                    carried_topic += usize::from(carried_topic_entry);
                }
            }
            Ok(other) => eprintln!("e2e: unexpected eth_getLogs result: {other}"),
            Err(e) => eprintln!("e2e: eth_getLogs retrying: {e}"),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Runs the release refill helper, records its streams into the preflight
/// evidence dir, and maps a failed run to an error naming the status plus a
/// bounded stderr tail (annotations truncate mid-line on large output).
async fn run_refill_helper(helper: &std::path::Path, args: &[String]) -> Result<()> {
    let out = tokio::process::Command::new(helper)
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output()
        .await
        .context("running the faucet refill helper")?;
    // The helper's captured streams are the record of where a slow refill
    // window went; the walrus funding writes its own copy under the generic
    // `faucet-refill-output.txt` name, so this one carries a distinct name
    // instead of being overwritten by the later phase.
    let record = format!(
        "exit code: {}\n--- stdout ---\n{}\n--- stderr ---\n{}\n",
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let evidence_dir = resolve_log_dir("podseq-e2e-preflight");
    if let Err(e) = write_evidence(&evidence_dir, "operator-refill-output.txt", &record) {
        eprintln!("e2e: could not write refill evidence: {e:#}");
    }
    if !out.status.success() {
        bail!(
            "faucet refill helper failed: {} {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Re-reads the balance after a successful helper run and fails the run
/// fast when the payout never landed above the budget — starving later
/// costs a 15-minute deploy retry loop before anything names the cause.
async fn confirm_refilled_balance(sender: &str, budget: u64, started_at: u64) -> Result<u64> {
    let refilled = sui_query_retrying(|| async {
        podseq_sui::settlement::sui_balance(SUI_RPC, sender)
            .await
            .context("re-reading SUI balance after refill")
    })
    .await?;
    println!("e2e: SUI balance after refill = {refilled} MIST (run budget {budget})");
    if refilled < budget {
        bail!(
            "refill helper succeeded but balance {refilled} is still under the {budget} \
             MIST run budget (started at {started_at}); see operator-refill-output.txt"
        );
    }
    Ok(refilled)
}

/// Checks the funded Sui key carries the combined run budget from
/// `podseq_e2e::run_budget` (the operator's measured deploy + settle + drill
/// course, plus the walrus wallet's funding target, which the run pulls from
/// this key by transfer instead of grinding the faucet mid-run). Each test
/// run deploys fresh because the workdir is ephemeral, so the key drains
/// across runs and must be refilled from the testnet faucet — the 2026-12-10
/// scheduled run started at 0.287 SUI under the old 0.1 SUI threshold and
/// starved the deploy, which retried an impossible 1.254 SUI budget every
/// 15 s until it timed out.
async fn preflight_sui_balance() -> Result<()> {
    let key_str = sui_signer_key_str()?.context("no funded Sui key available")?;
    let key =
        podseq_sui::parse_signer_key(&key_str).map_err(|e| anyhow!("invalid sui key: {e}"))?;
    let sender = key.public_key().derive_address();
    let sender_str = sender.to_string();
    let balance = sui_query_retrying(|| async {
        podseq_sui::settlement::sui_balance(SUI_RPC, &sender_str)
            .await
            .context("checking SUI balance")
    })
    .await?;
    let budget = run_budget::combined_run_budget_mist();
    if balance < budget {
        // The faucet PoW grind must outrun the checkpoint freshness window
        // (~60-90 s), so the refill runs through the release-profile helper
        // binary — a debug-profile grind cannot finish in time. CI builds it
        // next to the test binary; locally run `cargo build --release -p
        // podseq-e2e --bin faucet-refill` once.
        let helper = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../target/release/faucet-refill");
        if !helper.exists() {
            bail!(
                "balance {balance} < the {budget} MIST run budget and the \
                 release refill helper is missing at {}; build it with \
                 `cargo build --release -p podseq-e2e --bin faucet-refill`",
                helper.display()
            );
        }
        let args = run_budget::refill_helper_args(SUI_RPC, &sender_str, balance);
        println!("e2e: SUI balance before refill = {balance} MIST (run budget {budget})");
        run_refill_helper(&helper, &args).await?;
        confirm_refilled_balance(&sender_str, budget, balance).await?;
    } else {
        println!("e2e: SUI balance = {balance} MIST (run budget {budget})");
    }
    Ok(())
}

async fn wait_for_height(
    stack: &FullStack,
    http: &reqwest::Client,
    rpc_url: &str,
    min: u64,
    timeout: Duration,
) -> Result<u64> {
    let deadline = Instant::now() + timeout;
    loop {
        match podseq_e2e::eth::eth_block_number(http, rpc_url).await {
            Ok(h) if h >= min => return Ok(h),
            Ok(_) => {}
            Err(e) => eprintln!("e2e: eth_blockNumber retrying: {e}"),
        }
        if Instant::now() >= deadline {
            stack.dump_logs();
            bail!("wait_for_height({min}) timed out after {timeout:?}");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn wait_for_settlement(
    stack: &FullStack,
    registry_id: &str,
    timeout: Duration,
) -> Result<u64> {
    let deadline = Instant::now() + timeout;
    loop {
        match latest_height(SUI_RPC, registry_id).await {
            Ok(h) if h > 0 => return Ok(h),
            Ok(_) => {}
            Err(e) => eprintln!("e2e: latest_height RPC error (retrying): {e}"),
        }
        if Instant::now() >= deadline {
            stack.dump_logs();
            let da = da_leg_summary(&resolve_log_dir(stack.project_name()))
                .map(|summary| format!("; {summary}"))
                .unwrap_or_default();
            bail!("settlement never advanced on Sui after {timeout:?}{da}");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Fetches a Walrus blob, retrying transient errors. The blob is published
/// seconds before this runs; the aggregator may 404 or reset until it propagates.
async fn fetch_blob_retrying(
    client: &SuiClient,
    blob_id: &podseq_core::BlobId,
    timeout: Duration,
) -> Result<Vec<Block>> {
    let deadline = Instant::now() + timeout;
    let mut backoff = Duration::from_secs(2);
    let max_backoff = Duration::from_secs(15);
    loop {
        match client.fetch_blob(blob_id).await {
            Ok(bytes) => match podseq_sui::wire::decode(&bytes) {
                Ok(blocks) => return Ok(blocks),
                Err(e) => return Err(e).context("decoding walrus blob"),
            },
            Err(e) if e.is_transient() => {
                if Instant::now() >= deadline {
                    bail!("walrus fetch of {blob_id:?} never succeeded after {timeout:?}: {e}");
                }
                eprintln!("e2e: walrus fetch retrying: {e}");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(max_backoff);
            }
            Err(e) => return Err(e).context("walrus fetch failed"),
        }
    }
}

async fn eth_get_transaction_receipt(
    http: &reqwest::Client,
    rpc_url: &str,
    tx_hash: &str,
) -> Result<Option<serde_json::Value>> {
    // eth_getTransactionReceipt returns null when the tx hasn't been mined yet.
    // Don't use rpc_call (which errors on null result); handle it directly.
    let resp: serde_json::Value = http
        .post(rpc_url)
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_getTransactionReceipt",
            "params": [tx_hash],
        }))
        .send()
        .await?
        .json()
        .await?;
    if let Some(error) = resp.get("error") {
        bail!("rpc error (eth_getTransactionReceipt): {error}");
    }
    match resp.get("result") {
        Some(serde_json::Value::Null) | None => Ok(None),
        Some(v) => Ok(Some(v.clone())),
    }
}

async fn send_self_transfer(
    http: &reqwest::Client,
    rpc_url: &str,
    signer: &PrivateKeySigner,
    from: Address,
    chain_id: u64,
    nonce: u64,
) -> Result<String> {
    let forced = build_self_transfer(http, rpc_url, signer, from, chain_id, nonce).await?;
    let hash: String = rpc_call(
        http,
        rpc_url,
        "eth_sendRawTransaction",
        vec![format!("0x{}", hex::encode(&forced.raw)).into()],
    )
    .await?;
    Ok(hash)
}

/// A signed 1-wei self-transfer, in wire form: the 2718 envelope bytes and
/// their hash (keccak of the envelope — the receipt lookup key).
struct RawTransfer {
    raw: Vec<u8>,
    hash: String,
}

/// Builds and signs the transfer WITHOUT submitting it. The normal path hands
/// the bytes to `eth_sendRawTransaction`; the forced-inclusion path hands them
/// to the Sui inbox instead — the point of the escape hatch is that the
/// sequencer never sees the submission itself.
async fn build_self_transfer(
    http: &reqwest::Client,
    rpc_url: &str,
    signer: &PrivateKeySigner,
    from: Address,
    chain_id: u64,
    nonce: u64,
) -> Result<RawTransfer> {
    let price = eth_gas_price(http, rpc_url).await?;

    let mut tx = TxEip1559 {
        chain_id,
        nonce,
        gas_limit: 21_000,
        max_fee_per_gas: price,
        max_priority_fee_per_gas: price.min(2_000_000_000),
        to: TxKind::Call(from),
        value: U256::from(1),
        access_list: Default::default(),
        input: Default::default(),
    };
    let sig = signer.sign_transaction(&mut tx).await?;
    let typed: TypedTransaction = tx.into();
    let envelope = typed.into_envelope(sig);
    let raw = envelope.encoded_2718();
    let hash = format!("{:#x}", alloy_primitives::keccak256(&raw));
    Ok(RawTransfer { raw, hash })
}

/// Polls for a receipt and requires execution success, so an included-but-
/// reverted transfer cannot pass as inclusion.
async fn wait_for_receipt(
    http: &reqwest::Client,
    rpc_url: &str,
    tx_hash: &str,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if Instant::now() >= deadline {
            bail!("tx {tx_hash} never appeared in an L2 block within {timeout:?}");
        }
        if let Some(receipt) = eth_get_transaction_receipt(http, rpc_url, tx_hash).await? {
            let status = receipt.get("status").and_then(|s| s.as_str()).unwrap_or("");
            if status == "0x1" {
                return Ok(());
            }
            bail!("tx {tx_hash} mined but reverted (status {status})");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Polls the on-chain inbox until the settle cursor has recorded at least
/// `min_count` inclusions — the Sui-side proof that the sequencer met the
/// deadline and the settle passed the advanced cursor (`commit_with_cursor`).
async fn wait_for_inbox_inclusion(inbox_id: &str, min_count: u64, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let inbox: sui_sdk_types::Address = inbox_id.parse().context("parsing the inbox id")?;
    let reader = podseq_sui::inbox::InboxReader::new(
        podseq_sui::inbox::SuiInboxTransport::new(SUI_RPC),
        inbox,
    );
    loop {
        if Instant::now() >= deadline {
            bail!("inbox included_count never reached {min_count}; the settle cursor did not record the forced inclusion");
        }
        match reader.status().await {
            Ok(status) if status.included_count >= min_count => return Ok(()),
            Ok(status) => println!(
                "e2e: inbox cursor {} (next_nonce {}), waiting for the settle to record inclusion",
                status.included_count, status.next_nonce
            ),
            Err(e) => eprintln!("e2e: inbox status read retrying: {e}"),
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

// ---------- Bridge helpers ----------

/// Loads the relayer EVM key (32-byte secp256k1 hex) written by the harness.
fn load_relayer_signer(path: &std::path::Path) -> Result<PrivateKeySigner> {
    let hex_str = std::fs::read_to_string(path)
        .with_context(|| format!("reading relayer key {}", path.display()))?;
    let bytes = hex::decode(hex_str.trim().trim_start_matches("0x"))?;
    Ok(PrivateKeySigner::from_slice(&bytes)?)
}

/// Loads the funded Sui signer key from env or file.
fn sui_signer_key() -> Result<Ed25519PrivateKey> {
    let key_str = sui_signer_key_str()?.context("no funded Sui key available")?;
    podseq_sui::parse_signer_key(&key_str).map_err(|e| anyhow!("invalid sui key: {e}"))
}

/// Sends 0.5 native token from the genesis account to the relayer.
async fn fund_relayer(
    http: &reqwest::Client,
    rpc_url: &str,
    relayer: Address,
    chain_id: u64,
) -> Result<()> {
    let genesis = PrivateKeySigner::from_str(GENESIS_PKEY)?;
    let from: Address = GENESIS_ADDRESS.parse()?;
    let nonce = eth_get_transaction_count(http, rpc_url, from).await?;
    let price = eth_gas_price(http, rpc_url).await?;

    let mut tx = TxEip1559 {
        chain_id,
        nonce,
        gas_limit: 21_000,
        max_fee_per_gas: price,
        max_priority_fee_per_gas: price.min(2_000_000_000),
        to: TxKind::Call(relayer),
        // Genesis holds ~0.9996 ETH; send half so the transfer + gas fits.
        value: U256::from(500_000_000_000_000_000u64),
        access_list: Default::default(),
        input: Default::default(),
    };
    let sig = genesis.sign_transaction(&mut tx).await?;
    let typed: TypedTransaction = tx.into();
    let raw = typed.into_envelope(sig).encoded_2718();
    let _: String = rpc_call(
        http,
        rpc_url,
        "eth_sendRawTransaction",
        vec![format!("0x{}", hex::encode(&raw)).into()],
    )
    .await?;

    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if Instant::now() >= deadline {
            bail!("relayer funding tx never confirmed");
        }
        let bal_hex: String = rpc_call(
            http,
            rpc_url,
            "eth_getBalance",
            vec![format!("{relayer:?}").into(), "latest".into()],
        )
        .await?;
        if u128::from_str_radix(bal_hex.trim_start_matches("0x"), 16)? > 0 {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}
/// Sends a signed tx from the relayer account to an L2 contract and waits for
/// a successful receipt, returning it.
#[allow(clippy::too_many_arguments)]
async fn send_contract_tx(
    http: &reqwest::Client,
    rpc_url: &str,
    relayer: &PrivateKeySigner,
    chain_id: u64,
    to: &str,
    calldata: Vec<u8>,
    gas_limit: u64,
    label: &str,
) -> Result<serde_json::Value> {
    let from = relayer.address();
    let nonce = eth_get_transaction_count(http, rpc_url, from).await?;
    let price = eth_gas_price(http, rpc_url).await?;

    // Dry-run via eth_call to surface the revert reason before spending gas.
    let call_resp: serde_json::Value = http
        .post(rpc_url)
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_call",
            "params": [{
                "from": format!("{from:?}"),
                "to": to,
                "data": format!("0x{}", hex::encode(&calldata)),
            }, "latest"],
        }))
        .send()
        .await?
        .json()
        .await?;
    if let Some(result) = call_resp.get("result").and_then(|v| v.as_str()) {
        if result.starts_with("0x08c379a0") {
            bail!(
                "{label} would revert: {}",
                podseq_e2e::abi::decode_revert_string(result)
            );
        }
    }

    let mut tx = TxEip1559 {
        chain_id,
        nonce,
        gas_limit,
        max_fee_per_gas: price,
        max_priority_fee_per_gas: price.min(2_000_000_000),
        to: TxKind::Call(Address::from_str(to)?),
        value: U256::ZERO,
        access_list: Default::default(),
        input: calldata.into(),
    };
    let sig = relayer.sign_transaction(&mut tx).await?;
    let typed: TypedTransaction = tx.into();
    let raw = typed.into_envelope(sig).encoded_2718();
    let tx_hash: String = rpc_call(
        http,
        rpc_url,
        "eth_sendRawTransaction",
        vec![format!("0x{}", hex::encode(&raw)).into()],
    )
    .await?;

    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if Instant::now() >= deadline {
            bail!("{label} tx {tx_hash} never confirmed");
        }
        if let Some(receipt) = eth_get_transaction_receipt(http, rpc_url, &tx_hash).await? {
            let status = receipt
                .get("status")
                .and_then(|s| s.as_str())
                .unwrap_or("0x0");
            if status.eq_ignore_ascii_case("0x1") {
                return Ok(receipt);
            }
            if status.eq_ignore_ascii_case("0x0") {
                bail!("{label} tx reverted; receipt: {receipt}");
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Brings up the L2 side of the bridge: initializes the factory, configures the
/// predeployed canonical SUI token, adopts it into the factory registry, and
/// exercises the factory's permissionless creation path with an unrelated coin
/// type. All calls are one-time on a fresh chain.
async fn bootstrap_l2_bridge(
    http: &reqwest::Client,
    rpc_url: &str,
    relayer: &PrivateKeySigner,
    chain_id: u64,
) -> Result<()> {
    let from = relayer.address();
    send_contract_tx(
        http,
        rpc_url,
        relayer,
        chain_id,
        BRIDGE_FACTORY,
        encode_factory_initialize(from),
        100_000,
        "factory initialize",
    )
    .await?;

    send_contract_tx(
        http,
        rpc_url,
        relayer,
        chain_id,
        BRIDGE_TOKEN_PREDEPLOY,
        encode_bridge_initialize("Bridged SUI", "SUI", COIN_TYPE, from),
        200_000,
        "bridge initialize",
    )
    .await?;

    send_contract_tx(
        http,
        rpc_url,
        relayer,
        chain_id,
        BRIDGE_FACTORY,
        encode_adopt_bridge(COIN_TYPE, Address::from_str(BRIDGE_TOKEN_PREDEPLOY)?),
        200_000,
        "adoptBridge",
    )
    .await?;

    // The factory's permissionless creation path: anyone (here the same
    // account) can create the canonical token for a new coin type.
    send_contract_tx(
        http,
        rpc_url,
        relayer,
        chain_id,
        BRIDGE_FACTORY,
        encode_create_bridge("Test Coin", "TST", "0x5::test::TST"),
        3_000_000,
        "createBridge",
    )
    .await?;
    Ok(())
}

/// Polls until the factory is initialized and its relayer matches: that is the
/// relayer's own readiness condition. Tokens are created on demand.
async fn wait_for_relayer_ready(
    http: &reqwest::Client,
    rpc_url: &str,
    factory: &str,
    expected_relayer: Address,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(120);
    let init_sel = selector(b"initialized()");
    let relayer_sel = selector(b"relayer()");
    loop {
        if eth_call_bool(http, rpc_url, factory, &init_sel)
            .await
            .unwrap_or(false)
            && eth_call_address(http, rpc_url, factory, &relayer_sel)
                .await
                .is_ok_and(|r| r == expected_relayer)
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("bridge factory never became ready (initialized + relayer set)");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Submits `bridge::deposit<SUI>(vault, coin, recipient_l2)` on Sui.
async fn sui_deposit(
    key: &Ed25519PrivateKey,
    sender: sui_sdk_types::Address,
    package_id: &str,
    vault_id: &str,
    recipient_l2: [u8; 20],
    amount: u64,
) -> Result<()> {
    use sui_rpc::proto::sui::rpc::v2::ExecuteTransactionRequest;

    let mut rpc = sui_rpc::Client::new(SUI_RPC).map_err(|e| anyhow!("sui rpc: {e}"))?;
    let sui_type = TypeTag::from(StructTag::sui());
    let vault_id_addr = vault_id.parse().unwrap();

    // The gas coin races settlement's ongoing commits (~every 2s): Sui rejects
    // the tx when the object is locked or its version has moved. Rebuild and
    // retry fast enough to slip between commits.
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut backoff = Duration::from_millis(500);
    loop {
        let vault_input = ObjectInput::new(vault_id_addr);
        let function = Function::new(
            package_id.parse().unwrap(),
            Identifier::new("bridge").unwrap(),
            Identifier::new("deposit").unwrap(),
        )
        .with_type_args(vec![sui_type.clone()]);

        let mut builder = TransactionBuilder::new();
        let coin_arg = builder.coin(StructTag::sui(), amount);
        let vault_arg = builder.object(vault_input);
        let recipient_arg = builder.pure(&recipient_l2.to_vec());
        builder.move_call(function, vec![vault_arg, coin_arg, recipient_arg]);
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
            Ok::<_, anyhow::Error>(response)
        };

        match attempt.await {
            Ok(response) => {
                let response = response.into_inner();
                let status = response.transaction().effects().status().clone();
                if !status.success() {
                    bail!(
                        "deposit failed: {}",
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
                    return Err(e).context("execute deposit");
                }
                eprintln!("e2e: deposit retrying (object conflict): {msg}");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(1));
            }
        }
    }
}

/// Submits `initiateWithdrawal(bytes32,uint256)` on the L2 token and waits
/// for a successful receipt. Returns the block the burn was mined in — the
/// relayer-kill drill pins the cursor replay against it.
#[allow(clippy::too_many_arguments)]
async fn initiate_withdrawal(
    http: &reqwest::Client,
    rpc_url: &str,
    signer: &PrivateKeySigner,
    token: &str,
    chain_id: u64,
    sui_recipient: [u8; 32],
    amount: u64,
) -> Result<u64> {
    let from = signer.address();
    let nonce = eth_get_transaction_count(http, rpc_url, from).await?;
    let price = eth_gas_price(http, rpc_url).await?;

    let selector = selector(b"initiateWithdrawal(bytes32,uint256)");
    let mut calldata = selector;
    calldata.extend_from_slice(&sui_recipient);
    let mut amount_word = [0u8; 32];
    amount_word[24..].copy_from_slice(&amount.to_be_bytes());
    calldata.extend_from_slice(&amount_word);

    let mut tx = TxEip1559 {
        chain_id,
        nonce,
        gas_limit: 100_000,
        max_fee_per_gas: price,
        max_priority_fee_per_gas: price.min(2_000_000_000),
        to: TxKind::Call(Address::from_str(token)?),
        value: U256::ZERO,
        access_list: Default::default(),
        input: calldata.into(),
    };
    let sig = signer.sign_transaction(&mut tx).await?;
    let typed: TypedTransaction = tx.into();
    let raw = typed.into_envelope(sig).encoded_2718();
    let tx_hash: String = rpc_call(
        http,
        rpc_url,
        "eth_sendRawTransaction",
        vec![format!("0x{}", hex::encode(&raw)).into()],
    )
    .await?;

    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if Instant::now() >= deadline {
            bail!("withdrawal tx {tx_hash} never confirmed");
        }
        if let Some(receipt) = eth_get_transaction_receipt(http, rpc_url, &tx_hash).await? {
            if let Some(status) = receipt.get("status").and_then(|s| s.as_str()) {
                if status.eq_ignore_ascii_case("0x1") {
                    let block = receipt
                        .get("blockNumber")
                        .and_then(|b| b.as_str())
                        .and_then(|b| u64::from_str_radix(b.trim_start_matches("0x"), 16).ok())
                        .context("withdrawal receipt has no blockNumber")?;
                    return Ok(block);
                }
                if status.eq_ignore_ascii_case("0x0") {
                    bail!("withdrawal tx reverted");
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// The relayer-kill drill (K2, security review — bridge target): crash the
/// enshrined relayer inside the release/persist window on the running stack,
/// then prove the restart recovers with exactly-once semantics.
///
/// The injector (`PODSEQ_BRIDGE_CRASH_WITHDRAW_NONCE`, armed for burn nonce 2
/// in the rendered compose file) exits the process right after the Sui release
/// for the drill's burn confirms, before the withdrawal cursor persists. The
/// drill proves the crash was inside the window (the persisted cursor still
/// sits at or before the burn's block), disarms the injector by copying the
/// marker file into the stopped container, restarts, and requires:
///   - the replay to re-run the release as a `processed_withdrawals` no-op:
///     `withdraw_nonce` and the recipient's SUI balance stay at exactly-once,
///   - the cursor to advance past the burn log (the replay pass completed),
///   - settlement to resume on the restarted sequencer,
///   - a fresh post-restart withdrawal to relay end to end.
///
/// The release recipient is a fixed, never-funded address, so its SUI balance
/// moves only when a release lands — the exactly-once probe.
#[allow(clippy::too_many_arguments)] // test orchestrator threading the already-bound fixture handles
async fn run_relayer_crash_drill(
    stack: &FullStack,
    http: &reqwest::Client,
    rpc_url: &str,
    signer: &PrivateKeySigner,
    chain_id: u64,
    sui_key: &Ed25519PrivateKey,
    sui_sender: SuiAddress,
    package_id: &str,
    vault_id: &str,
    registry_id: &str,
) -> Result<()> {
    let evidence_dir = resolve_log_dir(stack.project_name());
    let drill_recipient = SuiAddress::new(DRILL_RELEASE_RECIPIENT);
    let drill_recipient_str = drill_recipient.to_string();
    let l2_recipient: [u8; 20] = GENESIS_ADDRESS.parse::<Address>()?.into();
    let mut journal = String::new();

    let nonce_before =
        sui_query_retrying(|| async { sui_vault_withdraw_nonce(vault_id).await }).await?;
    println!("e2e: relayer drill baseline withdraw_nonce = {nonce_before}");

    // Snapshot the drill recipient's balance BEFORE the armed burn: the
    // recipient address is a constant and testnet balances persist across
    // runs, so every earlier drill attempt that reached a release left its
    // 10 MIST behind (the 01-01 run read 60 MIST after five prior releases
    // plus its own). Exactly-once for THIS window is the relative delta.
    let recipient_before = sui_query_retrying(|| async {
        sui_balance(SUI_RPC, &drill_recipient_str)
            .await
            .map_err(anyhow::Error::from)
    })
    .await
    .context("reading the drill recipient's baseline SUI balance")?;

    // Pin the container's restart policy to `no` BEFORE the armed burn: the
    // injector exits the process within seconds of the release confirming,
    // and with the compose `unless-stopped` policy the auto-restart lands
    // before any post-release update could — the drill then polls a running
    // container forever. Manual stop/start is unaffected.
    stack
        .podseq_disable_restart()
        .context("disabling the podseq restart policy for the drill window")?;

    // Round 1: deposit #2 funds the vault, the mint refills the L2 token
    // balance the burn draws down, then the burn (nonce 2) releases — and the
    // injector crashes the process inside the release/persist window.
    sui_deposit(
        sui_key,
        sui_sender,
        package_id,
        vault_id,
        l2_recipient,
        BRIDGE_AMOUNT,
    )
    .await
    .context("drill deposit failed")?;
    println!("e2e: drill deposited {BRIDGE_AMOUNT} MIST on Sui");
    let l2_before = eth_balance_of(http, rpc_url, BRIDGE_TOKEN_PREDEPLOY, GENESIS_ADDRESS).await?;
    wait_for_l2_balance(
        http,
        rpc_url,
        BRIDGE_TOKEN_PREDEPLOY,
        GENESIS_ADDRESS,
        l2_before + BRIDGE_AMOUNT,
        Duration::from_secs(180),
    )
    .await
    .context("drill mint not observed on L2")?;

    let burn_block = initiate_withdrawal(
        http,
        rpc_url,
        signer,
        BRIDGE_TOKEN_PREDEPLOY,
        chain_id,
        DRILL_RELEASE_RECIPIENT,
        BRIDGE_AMOUNT,
    )
    .await
    .context("drill burn failed")?;
    println!("e2e: drill burn mined in block {burn_block}");
    wait_for_sui_release(vault_id, nonce_before, Duration::from_secs(180))
        .await
        .context("drill release not observed on Sui")?;
    println!("e2e: drill release confirmed on Sui");

    // The injector exits the process; the container must die on its own.
    let crash_deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if stack.podseq_exited() {
            break;
        }
        if Instant::now() >= crash_deadline {
            stack.dump_logs();
            bail!("podseq did not crash after the armed release");
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    stack
        .wait_for_log(
            |line| line.contains("crashing the process for the relayer-kill drill"),
            Instant::now() + Duration::from_secs(30),
        )
        .await
        .context("crash log line not found after the container exited")?;
    println!("e2e: podseq crashed inside the release window (exit observed, log line matched)");

    // Window proof: the persisted cursor must still sit at or before the
    // burn's block, so the restart is forced to replay the log.
    let cursor_after_crash = evidence_dir.join("bridge_cursors_after_crash.json");
    stack
        .copy_podseq_file_out("/app/data/bridge_cursors.json", &cursor_after_crash)
        .context("copying the cursor file out of the crashed container")?;
    let cursor: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&cursor_after_crash).context("reading the copied cursor file")?,
    )
    .context("cursor file does not parse")?;
    let cursor_block = cursor
        .get("next_l2_block")
        .and_then(|v| v.as_u64())
        .context("cursor file has no next_l2_block")?;
    anyhow::ensure!(
        cursor_block > 0,
        "cursor never indexed (next_l2_block = 0): the crash cannot be placed in the window"
    );
    anyhow::ensure!(
        cursor_block <= burn_block,
        "cursor already covers the burn block ({cursor_block} > {burn_block}): \
         the crash was not inside the release/persist window"
    );

    // Exactly-once on-chain state after the crash: this window's release
    // credited the recipient exactly once over its pre-drill balance.
    let expected = recipient_before + BRIDGE_AMOUNT;
    let released_now = sui_query_retrying(|| async {
        sui_balance(SUI_RPC, &drill_recipient_str)
            .await
            .map_err(anyhow::Error::from)
    })
    .await
    .context("reading the drill recipient's SUI balance")?;
    anyhow::ensure!(
        released_now == expected,
        "drill recipient balance {released_now} != {expected} (baseline \
         {recipient_before} + {BRIDGE_AMOUNT}): the release did not land \
         exactly once"
    );
    println!(
        "e2e: window proven (cursor at block {cursor_block} <= burn block {burn_block}); \
         release credited exactly once ({recipient_before} -> {released_now})"
    );
    journal.push_str(&format!(
        "burn block {burn_block}; cursor after crash {cursor_block} \
         (<= burn block: window proven); recipient balance \
         {recipient_before} -> {released_now} (exactly once)\n"
    ));

    // Disarm the injector inside the stopped container, then restart. The
    // restart is the operator action; the marker keeps the replay release
    // from crashing too.
    let marker = evidence_dir.join("bridge_drill_disarm");
    std::fs::write(&marker, b"disarmed").context("writing the disarm marker")?;
    stack
        .copy_podseq_file_in(&marker, "/app/data/bridge_drill_disarm")
        .context("disarming the injector in the stopped container")?;
    stack.start_sequencer().await.context("restarting podseq")?;
    stack
        .wait_for_log(
            |line| line.contains("bridge relayer started"),
            Instant::now() + Duration::from_secs(240),
        )
        .await
        .context("relayer did not come back after the restart")?;
    println!("e2e: podseq restarted; relayer reloading");

    // The replay pass must re-run the release (a `processed_withdrawals`
    // no-op) and persist a cursor past the burn log.
    let replay_deadline = Instant::now() + Duration::from_secs(300);
    let cursor_after_replay;
    loop {
        let file = evidence_dir.join("bridge_cursors_after_replay.json");
        match stack.copy_podseq_file_out("/app/data/bridge_cursors.json", &file) {
            Ok(()) => {
                if let Ok(parsed) =
                    serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&file)?)
                {
                    if let Some(block) = parsed.get("next_l2_block").and_then(|v| v.as_u64()) {
                        if block > burn_block {
                            cursor_after_replay = block;
                            break;
                        }
                    }
                }
            }
            Err(e) => eprintln!("e2e: cursor read retrying: {e}"),
        }
        if Instant::now() >= replay_deadline {
            stack.dump_logs();
            bail!("cursor never advanced past the burn block after the restart");
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    println!(
        "e2e: replay pass persisted the cursor past the burn (next_l2_block = {cursor_after_replay})"
    );

    // Exactly-once held through the restart: the replay no-opped.
    let after_replay = sui_query_retrying(|| async {
        sui_balance(SUI_RPC, &drill_recipient_str)
            .await
            .map_err(anyhow::Error::from)
    })
    .await
    .context("reading the drill recipient's SUI balance after the replay")?;
    anyhow::ensure!(
        after_replay == expected,
        "double release after the restart: recipient balance {after_replay} != {expected}"
    );
    let nonce_after_replay =
        sui_query_retrying(|| async { sui_vault_withdraw_nonce(vault_id).await }).await?;
    anyhow::ensure!(
        nonce_after_replay == nonce_before + 1,
        "withdraw_nonce advanced on the replay ({nonce_before} -> {nonce_after_replay})"
    );
    println!("e2e: replay no-opped; exactly-once held through the restart");
    journal.push_str(&format!(
        "cursor after replay {cursor_after_replay} (> burn block: pass completed); \
         recipient balance after replay {after_replay}; withdraw_nonce {nonce_after_replay} \
         (exactly once through the restart)\n"
    ));

    // Settlement resumed on the restarted sequencer.
    let height_at_restart = sui_query_retrying(|| async {
        latest_height(SUI_RPC, registry_id)
            .await
            .map_err(anyhow::Error::from)
    })
    .await?;
    let settle_deadline = Instant::now() + Duration::from_secs(300);
    loop {
        let height = sui_query_retrying(|| async {
            latest_height(SUI_RPC, registry_id)
                .await
                .map_err(anyhow::Error::from)
        })
        .await?;
        if height > height_at_restart {
            println!("e2e: settlement resumed on the restarted sequencer (height {height})");
            break;
        }
        if Instant::now() >= settle_deadline {
            stack.dump_logs();
            bail!("settlement did not resume after the restart (stuck at {height_at_restart})");
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }

    // Fresh relay post-restart: deposit #3, burn #3 (nonce 3), release #3.
    sui_deposit(
        sui_key,
        sui_sender,
        package_id,
        vault_id,
        l2_recipient,
        BRIDGE_AMOUNT,
    )
    .await
    .context("post-restart deposit failed")?;
    let l2_before_fresh =
        eth_balance_of(http, rpc_url, BRIDGE_TOKEN_PREDEPLOY, GENESIS_ADDRESS).await?;
    wait_for_l2_balance(
        http,
        rpc_url,
        BRIDGE_TOKEN_PREDEPLOY,
        GENESIS_ADDRESS,
        l2_before_fresh + BRIDGE_AMOUNT,
        Duration::from_secs(180),
    )
    .await
    .context("post-restart mint not observed on L2")?;
    initiate_withdrawal(
        http,
        rpc_url,
        signer,
        BRIDGE_TOKEN_PREDEPLOY,
        chain_id,
        DRILL_RELEASE_RECIPIENT,
        BRIDGE_AMOUNT,
    )
    .await
    .context("post-restart burn failed")?;
    wait_for_sui_release(vault_id, nonce_after_replay, Duration::from_secs(180))
        .await
        .context("post-restart release not observed on Sui")?;
    let after_fresh = sui_query_retrying(|| async {
        sui_balance(SUI_RPC, &drill_recipient_str)
            .await
            .map_err(anyhow::Error::from)
    })
    .await
    .context("reading the drill recipient's SUI balance after the fresh release")?;
    anyhow::ensure!(
        after_fresh == expected + BRIDGE_AMOUNT,
        "post-restart release credited wrong: recipient balance {after_fresh} != {}",
        expected + BRIDGE_AMOUNT
    );
    println!("e2e: fresh withdrawal relayed end to end after the recovery");
    journal.push_str(&format!(
        "recipient balance after the fresh release {after_fresh}; settlement resumed\n"
    ));
    let _ = write_evidence(&evidence_dir, "relayer-kill-drill.txt", &journal);

    Ok(())
}

/// The mint-kill drill (K2, security review — bridge target): crash the
/// enshrined relayer inside the mint/persist window on the running stack,
/// then prove the restart recovers by resyncing from the token's on-chain
/// mint cursor instead of re-sending the mint.
///
/// The injector (`PODSEQ_BRIDGE_CRASH_MINT_NONCE`, armed for deposit nonce 3
/// in the rendered compose file) exits the process right after the L2 mint
/// for the drill's deposit confirms, before the deposit cursor persists. The
/// drill proves the crash was inside the window (the persisted deposit
/// cursor still names the drill's nonce), disarms the injector by copying
/// its own marker file into the stopped container (the relayer drill's
/// marker must not pre-disarm this injector), restarts, and requires:
///   - the replay to resync the cursor from `lastMintedDepositNonce`/
///     `mintedAny` ("deposit already minted; syncing cursor" in the log),
///     not re-send the mint,
///   - the recipient's L2 token balance to stay at exactly-once,
///   - the deposit cursor to advance past the drill's nonce,
///   - settlement to resume on the restarted sequencer,
///   - a fresh post-restart deposit to mint end to end.
///
/// The mint credits the deposit's L2 recipient (the genesis address on the
/// predeploy token); its balance is cumulative across runs, so exactly-once
/// for this window is the relative delta over the pre-drill balance.
#[allow(clippy::too_many_arguments)] // test orchestrator threading the already-bound fixture handles
async fn run_mint_crash_drill(
    stack: &FullStack,
    http: &reqwest::Client,
    rpc_url: &str,
    sui_key: &Ed25519PrivateKey,
    sui_sender: SuiAddress,
    package_id: &str,
    vault_id: &str,
    registry_id: &str,
) -> Result<()> {
    let evidence_dir = resolve_log_dir(stack.project_name());
    let l2_recipient: [u8; 20] = GENESIS_ADDRESS.parse::<Address>()?.into();
    let mut journal = String::new();

    let l2_before = eth_balance_of(http, rpc_url, BRIDGE_TOKEN_PREDEPLOY, GENESIS_ADDRESS).await?;
    println!("e2e: mint drill baseline L2 token balance = {l2_before}");

    // Pin the container's restart policy to `no` BEFORE the armed deposit,
    // same reasoning as the relayer drill: the injector exits the process
    // within seconds of the mint confirming.
    stack
        .podseq_disable_restart()
        .context("disabling the podseq restart policy for the mint drill window")?;

    // Armed deposit: deposits 0-2 landed in the earlier legs, so this
    // deposit's nonce is 3 — the injector's target. It funds the vault only;
    // no burn follows, so the withdraw injector stays quiet.
    sui_deposit(
        sui_key,
        sui_sender,
        package_id,
        vault_id,
        l2_recipient,
        BRIDGE_AMOUNT,
    )
    .await
    .context("mint drill deposit failed")?;
    println!("e2e: mint drill deposited {BRIDGE_AMOUNT} MIST on Sui (deposit nonce 3)");

    // The armed mint must CONFIRM on L2 before the crash: the balance proof
    // doubles as the exactly-once credit for this window.
    wait_for_l2_balance(
        http,
        rpc_url,
        BRIDGE_TOKEN_PREDEPLOY,
        GENESIS_ADDRESS,
        l2_before + BRIDGE_AMOUNT,
        Duration::from_secs(180),
    )
    .await
    .context("mint drill's armed mint not observed on L2")?;
    println!(
        "e2e: mint drill's mint confirmed on L2 ({} -> {})",
        l2_before,
        l2_before + BRIDGE_AMOUNT
    );

    // The injector exits the process; the container must die on its own.
    let crash_deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if stack.podseq_exited() {
            break;
        }
        if Instant::now() >= crash_deadline {
            stack.dump_logs();
            bail!("podseq did not crash after the armed mint");
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    stack
        .wait_for_log(
            |line| line.contains("crashing the process for the mint-kill drill"),
            Instant::now() + Duration::from_secs(30),
        )
        .await
        .context("mint crash log line not found after the container exited")?;
    println!("e2e: podseq crashed inside the mint window (exit observed, log line matched)");

    // Window proof: the persisted deposit cursor must still name the drill's
    // nonce, so the restart is forced to re-read the minted deposit.
    let cursor_after_crash = evidence_dir.join("bridge_cursors_after_mint_crash.json");
    stack
        .copy_podseq_file_out("/app/data/bridge_cursors.json", &cursor_after_crash)
        .context("copying the cursor file out of the crashed container")?;
    let cursor: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&cursor_after_crash).context("reading the copied cursor file")?,
    )
    .context("cursor file does not parse")?;
    let cursor_deposit = cursor
        .get("next_deposit_nonce")
        .and_then(|v| v.as_u64())
        .context("cursor file has no next_deposit_nonce")?;
    anyhow::ensure!(
        cursor_deposit == 3,
        "deposit cursor already advanced past the armed mint \
         (next_deposit_nonce = {cursor_deposit}, expected 3): \
         the crash was not inside the mint/persist window"
    );

    // Exactly-once on-chain state after the crash: this window's mint
    // credited the recipient exactly once over its pre-drill balance.
    let minted_now = eth_balance_of(http, rpc_url, BRIDGE_TOKEN_PREDEPLOY, GENESIS_ADDRESS).await?;
    anyhow::ensure!(
        minted_now == l2_before + BRIDGE_AMOUNT,
        "armed mint credited {minted_now}, expected {} (baseline {l2_before})",
        l2_before + BRIDGE_AMOUNT
    );
    println!(
        "e2e: window proven (cursor at deposit {cursor_deposit} < next expected 4); \
         mint credited exactly once ({l2_before} -> {minted_now})"
    );
    journal.push_str(&format!(
        "deposit cursor after crash {cursor_deposit} (mint nonce 3 unpersisted: \
         window proven); L2 balance {l2_before} -> {minted_now} (exactly once)\n"
    ));

    // Disarm the mint injector inside the stopped container with ITS OWN
    // marker (the relayer drill's marker disarms only its injector), then
    // restart. The restart is the operator action; the marker keeps the
    // replay mint from crashing too.
    let marker = evidence_dir.join("bridge_drill_disarm_mint");
    std::fs::write(&marker, b"disarmed").context("writing the mint disarm marker")?;
    stack
        .copy_podseq_file_in(&marker, "/app/data/bridge_drill_disarm_mint")
        .context("disarming the mint injector in the stopped container")?;
    stack.start_sequencer().await.context("restarting podseq")?;
    stack
        .wait_for_log(
            |line| line.contains("bridge relayer started"),
            Instant::now() + Duration::from_secs(240),
        )
        .await
        .context("relayer did not come back after the restart")?;
    println!("e2e: podseq restarted; relayer reloading");

    // The replay pass must resync the cursor past the armed mint WITHOUT
    // re-sending: the deposit cursor advances to 4 and the resync log line
    // names the guard branch.
    let replay_deadline = Instant::now() + Duration::from_secs(300);
    let cursor_after_replay;
    loop {
        let file = evidence_dir.join("bridge_cursors_after_mint_replay.json");
        match stack.copy_podseq_file_out("/app/data/bridge_cursors.json", &file) {
            Ok(()) => {
                if let Ok(parsed) =
                    serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&file)?)
                {
                    if let Some(nonce) = parsed.get("next_deposit_nonce").and_then(|v| v.as_u64()) {
                        if nonce > 3 {
                            cursor_after_replay = nonce;
                            break;
                        }
                    }
                }
            }
            Err(e) => eprintln!("e2e: cursor read retrying: {e}"),
        }
        if Instant::now() >= replay_deadline {
            stack.dump_logs();
            bail!("deposit cursor never advanced past the armed mint after the restart");
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    stack
        .wait_for_log(
            |line| line.contains("deposit already minted; syncing cursor"),
            Instant::now() + Duration::from_secs(30),
        )
        .await
        .context("restart re-sent the mint instead of resyncing: no resync log line")?;
    println!(
        "e2e: replay resynced the deposit cursor (next_deposit_nonce = {cursor_after_replay})"
    );

    // Exactly-once held through the restart: no re-sent mint landed.
    let after_replay =
        eth_balance_of(http, rpc_url, BRIDGE_TOKEN_PREDEPLOY, GENESIS_ADDRESS).await?;
    anyhow::ensure!(
        after_replay == l2_before + BRIDGE_AMOUNT,
        "double mint after the restart: L2 balance {after_replay} != {}",
        l2_before + BRIDGE_AMOUNT
    );
    println!("e2e: replay did not re-send the mint; exactly-once held through the restart");
    journal.push_str(&format!(
        "cursor after replay {cursor_after_replay}; resync log matched; \
         L2 balance after replay {after_replay} (exactly once through the restart)\n"
    ));

    // Settlement resumed on the restarted sequencer.
    let height_at_restart = sui_query_retrying(|| async {
        latest_height(SUI_RPC, registry_id)
            .await
            .map_err(anyhow::Error::from)
    })
    .await?;
    let settle_deadline = Instant::now() + Duration::from_secs(300);
    loop {
        let height = sui_query_retrying(|| async {
            latest_height(SUI_RPC, registry_id)
                .await
                .map_err(anyhow::Error::from)
        })
        .await?;
        if height > height_at_restart {
            println!("e2e: settlement resumed on the restarted sequencer (height {height})");
            break;
        }
        if Instant::now() >= settle_deadline {
            stack.dump_logs();
            bail!("settlement did not resume after the restart (stuck at {height_at_restart})");
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }

    // Fresh relay post-restart: deposit 4 mints end to end.
    sui_deposit(
        sui_key,
        sui_sender,
        package_id,
        vault_id,
        l2_recipient,
        BRIDGE_AMOUNT,
    )
    .await
    .context("post-restart mint drill deposit failed")?;
    wait_for_l2_balance(
        http,
        rpc_url,
        BRIDGE_TOKEN_PREDEPLOY,
        GENESIS_ADDRESS,
        l2_before + 2 * BRIDGE_AMOUNT,
        Duration::from_secs(180),
    )
    .await
    .context("post-restart mint not observed on L2")?;
    println!("e2e: fresh deposit minted end to end after the recovery");
    journal.push_str(&format!(
        "L2 balance after the fresh deposit {}; settlement resumed\n",
        l2_before + 2 * BRIDGE_AMOUNT
    ));
    let _ = write_evidence(&evidence_dir, "mint-kill-drill.txt", &journal);

    Ok(())
}

/// Polls the L2 balance until it reaches `target`.
async fn wait_for_l2_balance(
    http: &reqwest::Client,
    rpc_url: &str,
    token: &str,
    holder: &str,
    target: u64,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        match eth_balance_of(http, rpc_url, token, holder).await {
            Ok(bal) if bal >= target => return Ok(()),
            Ok(_) => {}
            Err(e) if Instant::now() < deadline => eprintln!("e2e: eth_balanceOf retrying: {e}"),
            Err(e) => return Err(e),
        }
        if Instant::now() >= deadline {
            bail!("L2 balance for {holder} never reached {target}");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Polls the vault's withdraw_nonce until it advances (release observed).
async fn wait_for_sui_release(vault_id: &str, before: u64, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        match sui_vault_withdraw_nonce(vault_id).await {
            Ok(now) if now != before => return Ok(()),
            Ok(_) => {}
            Err(e) if Instant::now() < deadline => eprintln!("e2e: sui vault nonce retrying: {e}"),
            Err(e) => return Err(e),
        }
        if Instant::now() >= deadline {
            bail!("Sui vault withdraw_nonce never changed from {before}");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// The vault's `withdraw_nonce`, read via the podseq Sui client.
async fn sui_vault_withdraw_nonce(vault_id: &str) -> Result<u64> {
    podseq_sui::bridge::vault_status(SUI_RPC, vault_id)
        .await
        .map(|status| status.withdraw_nonce)
        .map_err(|e| anyhow!("vault status: {e}"))
}
