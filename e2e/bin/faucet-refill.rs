//! Release-profile faucet refill helper for the full-stack e2e.
//!
//! The faucet PoW grind must fit the challenge's acceptance window
//! (`windowSeconds`, ~60 s observed): a proof ground past it is rejected
//! stale no matter how good it is. `margin` divides the grind target into
//! the threshold — `margin` 1 grinds exactly the quoted difficulty (~20 s in
//! release); the old default 8 demanded a proof 8x harder than the window
//! could accept on CI hardware, so every grind staled and the refill burned
//! its budget re-grinding doomed proofs (the 2026-12-08 funding failure).
//! The window now bounds each grind and a hit re-rolls the challenge.
//! CI builds this binary with `cargo build --release` and the e2e preflight
//! invokes it when the funded key's balance is low.
//!
//! ```text
//! faucet-refill --rpc <url> --recipient <addr> [--faucet <url>]
//!               [--min-mist <u64>] [--attempts <n>] [--margin <n>]
//!               [--max-rounds <n>]
//! ```
//!
//! Rounds run through [`faucet::refill_in_rounds`]: a round whose faucet
//! attempts exhaust against a drain/overload window consumes its budget slot
//! but does not abort the refill — the next round re-reads the balance and
//! grinds fresh.

use std::time::Duration;

use anyhow::{anyhow, Context, Result};

use podseq_e2e::faucet;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<()> {
    let mut rpc = "https://fullnode.testnet.sui.io:443".to_string();
    let mut faucet_url = faucet::TESTNET_FAUCET.to_string();
    let mut recipient = String::new();
    let mut min_mist = 100_000_000_u64;
    let mut attempts = 3_usize;
    let mut margin = 1_u64;
    let mut max_rounds = 1_usize;

    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let mut next = || {
            args.next()
                .ok_or_else(|| anyhow!("missing value for {flag}"))
        };
        match flag.as_str() {
            "--rpc" => rpc = next()?,
            "--faucet" => faucet_url = next()?,
            "--recipient" => recipient = next()?,
            "--min-mist" => min_mist = next()?.parse().context("--min-mist is a u64")?,
            "--attempts" => attempts = next()?.parse().context("--attempts is a usize")?,
            "--margin" => margin = next()?.parse().context("--margin is a u64")?,
            "--max-rounds" => max_rounds = next()?.parse().context("--max-rounds is a usize")?,
            other => anyhow::bail!("unknown flag {other}"),
        }
    }
    if recipient.is_empty() {
        anyhow::bail!("--recipient is required");
    }

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()?;
    let balance = faucet::refill_in_rounds(min_mist, max_rounds, |target| {
        let http = http.clone();
        let rpc = rpc.clone();
        let faucet_url = faucet_url.clone();
        let recipient = recipient.clone();
        async move {
            faucet::ensure_balance(
                &http,
                &faucet_url,
                &rpc,
                &recipient,
                target,
                attempts,
                margin,
            )
            .await
        }
    })
    .await?;
    println!("refill complete: balance {balance} MIST at {recipient}");
    Ok(())
}
