//! Load generation + inclusion-latency measurement for the sequencer chain.
//!
//! Sends value transfers at a target rate through `eth_sendRawTransaction`,
//! tracks submit→receipt latency per transaction, and reports the throughput
//! and latency statistics that gate performance regressions in the full-stack
//! e2e. The aggregation math is pure and unit-tested; the engine is exercised
//! offline against a scripted JSON-RPC stub.

use alloy_consensus::{TxEip1559, TypedTransaction};
use alloy_eips::eip2718::Encodable2718;
use alloy_network::TxSigner;
use alloy_primitives::{Address, TxKind, U256};
use alloy_signer_local::PrivateKeySigner;
use anyhow::{Context, Result};
use std::time::{Duration, Instant};

/// Inclusion-latency statistics over the receipts collected in a run
/// (percentiles are nearest-rank over the sorted samples).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatencyStats {
    pub count: u64,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub p99_ms: u64,
    pub max_ms: u64,
}

/// Percentiles by nearest-rank; an empty sample set yields zeroed stats.
pub fn latency_stats(samples_ms: &[u64]) -> LatencyStats {
    let mut sorted: Vec<u64> = samples_ms.to_vec();
    sorted.sort_unstable();
    let pick = |q: f64| -> u64 {
        if sorted.is_empty() {
            return 0;
        }
        let idx = ((q * sorted.len() as f64).ceil() as usize).max(1);
        sorted[(idx - 1).min(sorted.len() - 1)]
    };
    LatencyStats {
        count: sorted.len() as u64,
        p50_ms: pick(0.50),
        p95_ms: pick(0.95),
        p99_ms: pick(0.99),
        max_ms: sorted.last().copied().unwrap_or(0),
    }
}

/// Aggregate outcome of one load run.
#[derive(Debug, Clone)]
pub struct LoadReport {
    pub submitted: u64,
    pub included: u64,
    pub failed: u64,
    pub wall_seconds: f64,
    pub included_tps: f64,
    pub latency: LatencyStats,
}

/// Builds the report and enforces its invariant: included + failed == submitted.
pub fn load_report(
    submitted: u64,
    included: u64,
    failed: u64,
    wall_seconds: f64,
    latencies_ms: &[u64],
) -> Result<LoadReport> {
    if included + failed != submitted {
        return Err(anyhow::anyhow!(
            "inconsistent load accounting: {included} included + {failed} failed != {submitted} submitted"
        ));
    }
    let included_tps = if wall_seconds > 0.0 {
        included as f64 / wall_seconds
    } else {
        0.0
    };
    Ok(LoadReport {
        submitted,
        included,
        failed,
        wall_seconds,
        included_tps,
        latency: latency_stats(latencies_ms),
    })
}

/// One in-flight transaction: wire hash plus the instant it was submitted.
#[derive(Debug, Clone)]
pub struct InFlight {
    pub hash: String,
    pub submitted_at: Instant,
}

/// A signed 1-wei legacy transfer in wire form: the 2718 envelope bytes and
/// their hash (keccak of the envelope — the receipt lookup key).
#[derive(Debug, Clone)]
pub struct RawTransfer {
    pub raw: Vec<u8>,
    pub hash: String,
}

/// Builds and signs the transfer without submitting it. `max_fee_per_gas`
/// comes from the gas price captured once at run start (the e2e pattern).
pub async fn build_self_transfer(
    signer: &PrivateKeySigner,
    from: Address,
    chain_id: u64,
    nonce: u64,
    max_fee_per_gas: u128,
) -> Result<RawTransfer> {
    let mut tx = TxEip1559 {
        chain_id,
        nonce,
        gas_limit: 21_000,
        max_fee_per_gas,
        max_priority_fee_per_gas: max_fee_per_gas.min(2_000_000_000),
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

/// Runs the send loop: `tps` transfers per second for `duration`, each with
/// its own sequential nonce starting at `base_nonce`. Returns the in-flight
/// set (hash + submit instant) for receipt collection.
#[allow(clippy::too_many_arguments)]
pub async fn send_phase(
    http: &reqwest::Client,
    rpc_url: &str,
    signer: &PrivateKeySigner,
    from: Address,
    chain_id: u64,
    base_nonce: u64,
    tps: u32,
    duration: Duration,
) -> Result<Vec<InFlight>> {
    let interval = Duration::from_millis(1000 / u64::from(tps.max(1)));
    let deadline = Instant::now() + duration;
    let max_fee = crate::eth::eth_gas_price(http, rpc_url).await?;
    let mut in_flight = Vec::new();
    let mut nonce = base_nonce;
    while Instant::now() < deadline {
        let started = Instant::now();
        let raw = build_self_transfer(signer, from, chain_id, nonce, max_fee)
            .await
            .with_context(|| format!("signing nonce {nonce}"))?;
        let hash: String = crate::eth::rpc_call(
            http,
            rpc_url,
            "eth_sendRawTransaction",
            vec![format!("0x{}", hex::encode(&raw.raw)).into()],
        )
        .await
        .with_context(|| format!("sending nonce {nonce}"))?;
        nonce += 1;
        in_flight.push(InFlight {
            hash,
            submitted_at: started,
        });
        let elapsed = started.elapsed();
        if elapsed < interval {
            tokio::time::sleep(interval - elapsed).await;
        }
    }
    Ok(in_flight)
}

/// Polls receipts for the in-flight set until all land or `receipt_timeout`
/// elapses past the send phase. Returns included/failed counts and the
/// inclusion-latency samples in milliseconds.
pub async fn collect_receipts(
    http: &reqwest::Client,
    rpc_url: &str,
    mut in_flight: Vec<InFlight>,
    receipt_timeout: Duration,
) -> Result<(u64, u64, Vec<u64>)> {
    let deadline = Instant::now() + receipt_timeout;
    let mut included = 0u64;
    let mut failed = 0u64;
    let mut latencies = Vec::new();
    while !in_flight.is_empty() && Instant::now() < deadline {
        let mut still = Vec::new();
        for tx in in_flight.drain(..) {
            let receipt: Option<serde_json::Value> = crate::eth::rpc_call(
                http,
                rpc_url,
                "eth_getTransactionReceipt",
                // The stored hash is the sendRawTransaction result, already
                // 0x-prefixed — pass it verbatim.
                vec![serde_json::Value::String(tx.hash.clone())],
            )
            .await
            .with_context(|| format!("receipt lookup {}", tx.hash))?;
            match receipt {
                Some(r) if r.get("status").and_then(|s| s.as_str()) == Some("0x1") => {
                    included += 1;
                    latencies.push(tx.submitted_at.elapsed().as_millis() as u64);
                }
                Some(_) => failed += 1,
                None => still.push(tx),
            }
        }
        in_flight = still;
        if !in_flight.is_empty() {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    failed += in_flight.len() as u64;
    Ok((included, failed, latencies))
}

/// Convenience: send phase + receipt collection + report in one call.
#[allow(clippy::too_many_arguments)]
pub async fn run_load(
    http: &reqwest::Client,
    rpc_url: &str,
    signer: &PrivateKeySigner,
    from: Address,
    chain_id: u64,
    base_nonce: u64,
    tps: u32,
    duration: Duration,
    receipt_timeout: Duration,
) -> Result<LoadReport> {
    let started = Instant::now();
    let in_flight = send_phase(
        http, rpc_url, signer, from, chain_id, base_nonce, tps, duration,
    )
    .await?;
    let submitted = in_flight.len() as u64;
    let (included, failed, latencies) =
        collect_receipts(http, rpc_url, in_flight, receipt_timeout).await?;
    let wall = started.elapsed().as_secs_f64();
    load_report(submitted, included, failed, wall, &latencies)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_samples_yield_zeroed_stats() {
        let s = latency_stats(&[]);
        assert_eq!(
            s,
            LatencyStats {
                count: 0,
                p50_ms: 0,
                p95_ms: 0,
                p99_ms: 0,
                max_ms: 0
            }
        );
    }

    #[test]
    fn percentiles_are_nearest_rank_over_sorted_samples() {
        // deliberately unsorted input
        let s = latency_stats(&[900, 100, 500, 100, 700, 300, 1300, 200, 400, 600]);
        assert_eq!(s.count, 10);
        // sorted: 100,100,200,300,400,500,600,700,900,1300
        assert_eq!(s.p50_ms, 400); // ceil(0.5*10)=5th of sorted [100,100,200,300,400,...]
        assert_eq!(s.p95_ms, 1300); // ceil(0.95*10)=10th
        assert_eq!(s.p99_ms, 1300); // ceil(0.99*10)=10th
        assert_eq!(s.max_ms, 1300);
    }

    #[test]
    fn single_sample_is_its_own_percentile() {
        let s = latency_stats(&[42]);
        assert_eq!(
            s,
            LatencyStats {
                count: 1,
                p50_ms: 42,
                p95_ms: 42,
                p99_ms: 42,
                max_ms: 42
            }
        );
    }

    #[test]
    fn report_tps_is_included_over_wall_time() {
        let r = load_report(100, 95, 5, 20.0, &[10, 20, 30]).unwrap();
        assert_eq!(r.submitted, 100);
        assert_eq!(r.included, 95);
        assert_eq!(r.failed, 5);
        assert!((r.included_tps - 4.75).abs() < 1e-9);
        assert_eq!(r.latency.count, 3);
    }

    /// The report invariant is load-bearing: an accounting mismatch means the
    /// receipt collector double-counted or dropped txs — that must fail loud.
    #[test]
    fn inconsistent_accounting_fails_the_report() {
        assert!(load_report(10, 4, 5, 1.0, &[]).is_err());
    }

    /// Offline engine test against a VALIDATING JSON-RPC stub: the stub
    /// issues a distinct hash per send and errors on any receipt lookup
    /// whose hash it never issued, so a malformed lookup key (e.g. a double
    /// `0x` prefix on the already-prefixed node result) fails the run
    /// instead of silently timing every tx out.
    #[tokio::test]
    async fn engine_runs_against_a_validating_rpc_stub() {
        use std::collections::HashSet;
        use std::sync::{Arc, Mutex};

        let issued: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stub_issued = Arc::clone(&issued);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let stub_issued = Arc::clone(&stub_issued);
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = vec![0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let text = String::from_utf8_lossy(&buf).to_string();
                    let body = text
                        .rsplit("\r\n\r\n")
                        .next()
                        .unwrap_or("")
                        .trim_end_matches('\0')
                        .trim();
                    let req: serde_json::Value =
                        serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
                    let method = req["method"].as_str().unwrap_or_default().to_string();
                    let payload = match method.as_str() {
                        "eth_sendRawTransaction" => {
                            let raw = req["params"][0].as_str().unwrap_or_default();
                            let hash =
                                format!("{:#x}", alloy_primitives::keccak256(raw.as_bytes()));
                            stub_issued.lock().unwrap().insert(hash.clone());
                            format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"{hash}\"}}")
                        }
                        "eth_gasPrice" => {
                            r#"{"jsonrpc":"2.0","id":1,"result":"0x1"}"#.to_string()
                        }
                        "eth_getTransactionReceipt" => {
                            let lookup = req["params"][0].as_str().unwrap_or_default();
                            if stub_issued.lock().unwrap().contains(lookup) {
                                r#"{"jsonrpc":"2.0","id":1,"result":{"status":"0x1"}}"#
                                    .to_string()
                            } else {
                                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"unknown tx hash"}}"#.to_string()
                            }
                        }
                        _ => r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"unknown method"}}"#.to_string(),
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        payload.len(),
                        payload
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        let signer: PrivateKeySigner =
            "1111111111111111111111111111111111111111111111111111111111111111"
                .parse()
                .unwrap();
        let from = signer.address();
        let report = run_load(
            &reqwest::Client::new(),
            &format!("http://{addr}"),
            &signer,
            from,
            1,
            0,
            200,
            Duration::from_millis(500),
            Duration::from_secs(3),
        )
        .await
        .expect("load run against the validating stub");
        server.abort();
        assert_eq!(report.failed, 0);
        assert_eq!(report.included, report.submitted);
        assert!(
            report.submitted >= 50,
            "~100 sends at 200 tps over 0.5 s, got {}",
            report.submitted
        );
        assert!(report.included_tps > 50.0);
        assert_eq!(report.latency.count, report.included);
    }
}
