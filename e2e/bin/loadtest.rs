//! Release-profile load generator for the sequencer chain (standalone).
//!
//! Sends 1-wei transfers at a target rate and reports throughput plus
//! inclusion-latency percentiles. Runs against any endpoint:
//!
//! ```text
//! loadtest --rpc <url> --l2-key <hex-or-path> [--chain-id <n>]
//!          [--tps <n>] [--duration-secs <s>] [--receipt-timeout-secs <s>]
//! ```
//!
//! Needs release speed only for long/high-rate runs; a debug build works for
//! smoke-rate probes.

use std::time::Duration;

use alloy_signer_local::PrivateKeySigner;
use anyhow::{anyhow, bail, Context, Result};

use podseq_e2e::loadgen;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<()> {
    let mut rpc = String::new();
    let mut l2_key = String::new();
    let mut chain_id: u64 = 0; // 0 = fetch from the endpoint
    let mut tps: u32 = 25;
    let mut duration = Duration::from_secs(60);
    let mut receipt_timeout = Duration::from_secs(60);

    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let mut next = || {
            args.next()
                .ok_or_else(|| anyhow!("missing value for {flag}"))
        };
        match flag.as_str() {
            "--rpc" => rpc = next()?,
            "--l2-key" => l2_key = next()?,
            "--chain-id" => chain_id = next()?.parse().context("--chain-id is a u64")?,
            "--tps" => tps = next()?.parse().context("--tps is a u32")?,
            "--duration-secs" => {
                duration = Duration::from_secs(next()?.parse().context("--duration-secs is a u64")?)
            }
            "--receipt-timeout-secs" => {
                receipt_timeout =
                    Duration::from_secs(next()?.parse().context("--receipt-timeout-secs is a u64")?)
            }
            other => bail!("unknown flag {other}"),
        }
    }
    if rpc.is_empty() || l2_key.is_empty() {
        bail!("--rpc and --l2-key are required");
    }

    let key_text = if std::path::Path::new(&l2_key).exists() {
        std::fs::read_to_string(&l2_key).context("reading the L2 key file")?
    } else {
        l2_key.clone()
    };
    let key_hex = key_text.trim().trim_start_matches("0x").to_string();
    let signer: PrivateKeySigner = key_hex.parse().context("parsing the L2 private key")?;
    let from = signer.address();

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;
    let chain_id = if chain_id == 0 {
        podseq_e2e::eth::eth_chain_id(&http, &rpc).await?
    } else {
        chain_id
    };
    let base_nonce = podseq_e2e::eth::eth_get_transaction_count(&http, &rpc, from).await?;

    println!(
        "loadtest: chain {chain_id}, from {from}, nonce {base_nonce}, {tps} tps for {} s",
        duration.as_secs()
    );
    let report = loadgen::run_load(
        &http,
        &rpc,
        &signer,
        from,
        chain_id,
        base_nonce,
        tps,
        duration,
        receipt_timeout,
    )
    .await?;

    println!(
        "{{\"submitted\":{},\"included\":{},\"failed\":{},\"wall_seconds\":{:.2},\"included_tps\":{:.2},\"p50_ms\":{},\"p95_ms\":{},\"p99_ms\":{},\"max_ms\":{}}}",
        report.submitted,
        report.included,
        report.failed,
        report.wall_seconds,
        report.included_tps,
        report.latency.p50_ms,
        report.latency.p95_ms,
        report.latency.p99_ms,
        report.latency.max_ms
    );
    if report.failed > 0 {
        bail!(
            "{} of {} submissions failed (dropped past the receipt timeout)",
            report.failed,
            report.submitted
        );
    }
    Ok(())
}
