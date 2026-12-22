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
    da_leg_summary, full_node_config_toml, parse_prom_gauge, require_docker, resolve_log_dir,
    sui_signer_key as sui_signer_key_str, write_evidence, FullStack, BRIDGE_FACTORY,
    BRIDGE_TOKEN_PREDEPLOY, CARRIER_PREDEPLOY, GENESIS_ADDRESS, GENESIS_PKEY, SETTLE_FIRST_WAIT,
};
use podseq_sui::inbox::SuiInboxTransport;
use podseq_sui::rotation::{self, OpsCaps, Role, RotationTargets, RotationWatcher};
use podseq_sui::{
    settlement::{commitment_at, latest_height, table_uid},
    Client as SuiClient, Config as SuiConfig,
};
use sui_crypto::ed25519::Ed25519PrivateKey;
use sui_crypto::SuiSigner;
use sui_sdk_types::Identifier;
use sui_sdk_types::StructTag;
use sui_sdk_types::TypeTag;
use sui_transaction_builder::{Function, ObjectInput, TransactionBuilder};

const RPC_PORT: u16 = 18745;
const ENGINE_PORT: u16 = 18751;
const WALRUS_PORT: u16 = 18761;

const SUI_RPC: &str = "https://fullnode.testnet.sui.io:443";

/// SUI coin type bridged by the test.
const COIN_TYPE: &str = "0x2::sui::SUI";
/// Amount deposited and then withdrawn back, in MIST (0.01 SUI).
const BRIDGE_AMOUNT: u64 = 10_000_000;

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

// ---- Rotation drill (K4) ----

/// Everything the drill needs to name the ceremony: the watcher over both
/// rotation states, the staged key's address, the object ids, and both
/// `OpsCap`s from the config the deploy wrote back.
#[allow(clippy::type_complexity)]
async fn rotation_drill_parts(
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
async fn rotation_roles(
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
async fn run_rotation_drill_stage(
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

    podseq_e2e::walrus::transfer_sui_from_operator(
        SUI_RPC,
        sui_key,
        staged_addr,
        run_budget::STAGED_KEY_FUNDING_MIST,
    )
    .await
    .context("funding the staged rotation key")?;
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
async fn run_rotation_drill_finish(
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
    let continuity_deadline = Instant::now() + Duration::from_secs(240);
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

/// The full-node halt drill (K3: deadline verification exercised against a
/// deliberately misbehaving settle path — a drill, not just fuzz).
///
/// Drives [`halt_drill_steps`], writing the step journal and the drill
/// containers' logs to the evidence dir whether the drill passes or fails.
async fn run_full_node_halt_drill(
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
async fn halt_drill_steps(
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
            podseq_e2e::walrus::e2e_walrus_config(),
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
async fn full_node_gauge(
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
async fn wait_for_full_node_status(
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
async fn wait_for_recovery(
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

/// Narrows the inclusion window to the 60 s minimum via
/// `settlement::request_window_change`, driven by the deployer key holding
/// the minted `OpsCap` — the cold-custody authority the hot sequencer key
/// cannot bypass. Same rebuild-and-retry shape as [`sui_deposit`]: the
/// funded key's gas coin races settlement's ongoing commits.
async fn narrow_inclusion_window(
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

/// Submits raw bytes to the Sui inbox, retrying like `sui_deposit`: the
/// funded key's gas coin races settlement's ongoing commits, and a lost race
/// consumes no inbox nonce, so a rebuild-and-retry is safe.
async fn submit_to_inbox_with_retry(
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

/// Runs a read-only Sui query with retry. These calls race no transaction,
/// but the gRPC endpoint hiccups intermittently; a single failure would waste
/// the whole run.
async fn sui_query_retrying<F, Fut, T>(op: F) -> Result<T>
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

/// Polls the config for an object id podseq writes back.
async fn wait_for_config_id(stack: &FullStack, section: &str, key: &str) -> Result<String> {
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

/// Calls `initiateWithdrawal(bytes32,uint256)` on the L2 Bridge (burns tokens).
async fn initiate_withdrawal(
    http: &reqwest::Client,
    rpc_url: &str,
    signer: &PrivateKeySigner,
    token: &str,
    chain_id: u64,
    sui_recipient: [u8; 32],
    amount: u64,
) -> Result<()> {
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
                    return Ok(());
                }
                if status.eq_ignore_ascii_case("0x0") {
                    bail!("withdrawal tx reverted");
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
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
