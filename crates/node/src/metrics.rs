//! Prometheus metrics for the podseq sequencer.
//!
//! Exposes a `/metrics` HTTP endpoint in the Prometheus text exposition format
//! when `[metrics] enabled = true` is set in the config. The endpoint is served
//! on a background tokio task and does not block the sequencer loop.
//!
//! Metric naming follows the Prometheus convention:
//! - Counters end with `_total`
//! - Histograms end with `_duration_seconds`
//! - Gauges have no suffix

use std::net::SocketAddr;
use std::sync::Arc;

use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::{exponential_buckets, Histogram};
use prometheus_client::registry::Registry;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tracing::{error, info};

/// All metric instruments used by the sequencer.
///
/// Constructed once via [`PodseqMetrics::new`] and shared as `Arc<PodseqMetrics>`
/// across the runner, bridge, and HTTP server.
#[derive(Debug)]
pub struct PodseqMetrics {
    pub registry: Registry,
    /// Current chain head height.
    pub block_height: Gauge,
    /// Total blocks produced since startup.
    pub blocks_built: Counter,
    /// Walrus DA publish latency per attempt (success and failure).
    pub da_publish_duration: Histogram,
    /// Total Walrus DA publish attempts that failed.
    pub da_publish_errors_total: Counter,
    /// DA batches flushed by age (`walrus.batch_flush_ms`) before the size
    /// threshold was reached.
    pub da_time_flushes_total: Counter,
    /// Latency of the successful Sui settlement RPC for each block.
    pub settlement_duration: Histogram,
    /// Blocks buffered in the finalizer channel.
    pub pending_blocks: Gauge,
    /// Settlement key's SUI balance in mistos.
    pub sui_gas_balance: Gauge,
    /// Bridge deposits minted on L2.
    pub bridge_deposits_total: Counter,
    /// Bridge withdrawals released on Sui.
    pub bridge_withdrawals_total: Counter,
    /// Canonical L2 tokens created through the factory by this relayer.
    pub bridge_tokens_created_total: Counter,
    /// Force-inclusion deadline verdict a full node last read from Sui:
    /// 0 disabled, 1 active, 2 halted, 3 violated, 4 read error.
    pub deadline_status: Gauge,
    /// Seconds the oldest pending forced transaction is past its deadline;
    /// 0 unless the verdict is halted or violated.
    pub deadline_overdue_seconds: Gauge,
    /// Latest block height settled on Sui (read per sync poll on full nodes,
    /// per settle on the sequencer).
    pub settlement_height: Gauge,
    /// Settled-state-root verification verdict on a full node: 0 disabled,
    /// 1 verified, 2 no anchor, 3 mismatch, 4 read error.
    pub state_root_status: Gauge,
    /// Settled-state-root mismatches this full node has detected.
    pub state_root_mismatches_total: Counter,
    /// Applied-block integrity gate state on a full node: 1 accepting,
    /// 2 latched (a settled block failed local validation).
    pub block_gate_status: Gauge,
    /// Blocks rejected by a full node's applied-block integrity gate.
    pub block_gate_rejections_total: Counter,
    /// The gas reserve's SUI balance in mist (0 until the first read).
    pub reserve_sui_balance: Gauge,
    /// Completed settlement-key gas top-ups.
    pub gas_topups_total: Counter,
    /// Force-inclusion pool submissions that failed: pool rejections and
    /// transport failures alike.
    pub inbox_submit_failures_total: Counter,
    /// Carrier transactions accepted by the pool: submissions the pool
    /// refused raw, carried onto the chain instead.
    pub inbox_carriers_total: Counter,
    /// Settle attempts the contract refused with a Move abort (any class).
    pub settlement_abort: Counter,
    /// Times the settlement/bridge package id was repointed to the
    /// Registry's chain-published active-package pointer.
    pub package_pointer_changes_total: Counter,
    /// JSON-RPC requests forwarded by the RPC proxy to the upstream.
    pub rpc_proxy_requests_total: Counter,
    /// JSON-RPC requests rejected by the RPC proxy's rate limit (HTTP 429).
    pub rpc_proxy_limited_total: Counter,
    /// Upstream round-trip latency for proxied JSON-RPC requests.
    pub rpc_proxy_request_duration: Histogram,
}

impl PodseqMetrics {
    /// Creates a new metrics instance with all instruments registered.
    pub fn new() -> Self {
        let mut registry = Registry::default();

        let block_height = Gauge::default();
        registry.register(
            "podseq_block_height",
            "Current chain head height",
            block_height.clone(),
        );

        let blocks_built = Counter::default();
        registry.register(
            "podseq_blocks_built",
            "Total blocks produced since startup",
            blocks_built.clone(),
        );

        let da_publish_duration = Histogram::new(exponential_buckets(0.01, 2.0, 13));
        registry.register(
            "podseq_da_publish_duration_seconds",
            "Walrus DA publish latency per attempt (success and failure)",
            da_publish_duration.clone(),
        );

        let da_publish_errors_total = Counter::default();
        registry.register(
            "podseq_da_publish_errors",
            "Total Walrus DA publish attempts that failed",
            da_publish_errors_total.clone(),
        );

        let da_time_flushes_total = Counter::default();
        registry.register(
            "podseq_da_time_flushes",
            "DA batches flushed by batch_flush_ms age before the size threshold",
            da_time_flushes_total.clone(),
        );

        let settlement_duration = Histogram::new(exponential_buckets(0.01, 2.0, 13));
        registry.register(
            "podseq_settlement_duration_seconds",
            "Latency of the successful Sui settlement RPC for each block",
            settlement_duration.clone(),
        );

        let pending_blocks = Gauge::default();
        registry.register(
            "podseq_pending_blocks",
            "Blocks buffered in the finalizer channel",
            pending_blocks.clone(),
        );

        let sui_gas_balance = Gauge::default();
        registry.register(
            "podseq_sui_gas_balance_mist",
            "Settlement key SUI balance in mistos",
            sui_gas_balance.clone(),
        );

        let bridge_deposits_total = Counter::default();
        registry.register(
            "podseq_bridge_deposits",
            "Bridge deposits minted on L2",
            bridge_deposits_total.clone(),
        );

        let bridge_withdrawals_total = Counter::default();
        registry.register(
            "podseq_bridge_withdrawals",
            "Bridge withdrawals released on Sui",
            bridge_withdrawals_total.clone(),
        );

        let bridge_tokens_created_total = Counter::default();
        registry.register(
            "podseq_bridge_tokens_created",
            "Canonical L2 bridge tokens created through the factory",
            bridge_tokens_created_total.clone(),
        );

        let deadline_status = Gauge::default();
        registry.register(
            "podseq_deadline_status",
            "Force-inclusion deadline verdict: 0 disabled, 1 active, 2 halted, \
             3 violated, 4 read error",
            deadline_status.clone(),
        );

        let deadline_overdue_seconds = Gauge::default();
        registry.register(
            "podseq_deadline_overdue_seconds",
            "Seconds the oldest pending forced transaction is past its deadline",
            deadline_overdue_seconds.clone(),
        );

        let settlement_height = Gauge::default();
        registry.register(
            "podseq_settlement_height",
            "Latest block height settled on Sui",
            settlement_height.clone(),
        );

        let state_root_status = Gauge::default();
        registry.register(
            "podseq_state_root_status",
            "Settled-state-root verification verdict: 0 disabled, 1 verified, \
             2 no anchor, 3 mismatch, 4 read error",
            state_root_status.clone(),
        );

        let state_root_mismatches_total = Counter::default();
        registry.register(
            "podseq_state_root_mismatches",
            "Settled-state-root mismatches detected by this full node",
            state_root_mismatches_total.clone(),
        );

        let block_gate_status = Gauge::default();
        registry.register(
            "podseq_block_gate_status",
            "Applied-block integrity gate on a full node: 1 accepting, 2 latched",
            block_gate_status.clone(),
        );

        let block_gate_rejections_total = Counter::default();
        registry.register(
            "podseq_block_gate_rejections",
            "Blocks rejected by a full node's applied-block integrity gate",
            block_gate_rejections_total.clone(),
        );

        let reserve_sui_balance = Gauge::default();
        registry.register(
            "podseq_reserve_sui_balance_mist",
            "The gas reserve's SUI balance in mist",
            reserve_sui_balance.clone(),
        );

        let gas_topups_total = Counter::default();
        registry.register(
            "podseq_gas_topups",
            "Completed settlement-key gas top-ups",
            gas_topups_total.clone(),
        );

        let inbox_submit_failures_total = Counter::default();
        registry.register(
            "podseq_inbox_submit_failures",
            "Force-inclusion pool submissions that failed",
            inbox_submit_failures_total.clone(),
        );

        let inbox_carriers_total = Counter::default();
        registry.register(
            "podseq_inbox_carriers",
            "Carrier transactions accepted by the pool",
            inbox_carriers_total.clone(),
        );

        let settlement_abort = Counter::default();
        registry.register(
            "podseq_settlement_abort",
            "Settle attempts the contract refused with a Move abort",
            settlement_abort.clone(),
        );

        let package_pointer_changes_total = Counter::default();
        registry.register(
            "podseq_package_pointer_changes",
            "Times the package id was repointed to the chain-published active-package pointer",
            package_pointer_changes_total.clone(),
        );

        let rpc_proxy_requests_total = Counter::default();
        registry.register(
            "podseq_rpc_proxy_requests",
            "JSON-RPC requests forwarded by the RPC proxy",
            rpc_proxy_requests_total.clone(),
        );

        let rpc_proxy_limited_total = Counter::default();
        registry.register(
            "podseq_rpc_proxy_limited",
            "JSON-RPC requests rejected by the RPC proxy rate limit",
            rpc_proxy_limited_total.clone(),
        );

        let rpc_proxy_request_duration = Histogram::new(exponential_buckets(0.001, 2.0, 13));
        registry.register(
            "podseq_rpc_proxy_request_duration_seconds",
            "Upstream round-trip latency for proxied JSON-RPC requests",
            rpc_proxy_request_duration.clone(),
        );

        Self {
            registry,
            block_height,
            blocks_built,
            da_publish_duration,
            da_publish_errors_total,
            da_time_flushes_total,
            settlement_duration,
            pending_blocks,
            sui_gas_balance,
            bridge_deposits_total,
            bridge_withdrawals_total,
            bridge_tokens_created_total,
            deadline_status,
            deadline_overdue_seconds,
            settlement_height,
            state_root_status,
            state_root_mismatches_total,
            block_gate_status,
            block_gate_rejections_total,
            reserve_sui_balance,
            gas_topups_total,
            inbox_submit_failures_total,
            inbox_carriers_total,
            settlement_abort,
            package_pointer_changes_total,
            rpc_proxy_requests_total,
            rpc_proxy_limited_total,
            rpc_proxy_request_duration,
        }
    }
}

impl Default for PodseqMetrics {
    fn default() -> Self {
        Self::new()
    }
}

/// Serves the Prometheus text exposition format on a TCP listener.
///
/// Binds to `addr` and responds to every HTTP request with the full metrics
/// payload. A GET to `/healthz` returns 200 OK with an empty body for
/// liveness probes. The task runs until the provided [`Notify`] is signalled.
pub async fn serve(
    metrics: Arc<PodseqMetrics>,
    addr: SocketAddr,
    shutdown: Arc<tokio::sync::Notify>,
) {
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            error!(addr = %addr, error = %e, "failed to bind metrics endpoint");
            return;
        }
    };
    info!(addr = %addr, "metrics endpoint listening");

    loop {
        let (stream, _peer) = match tokio::select! {
            result = listener.accept() => result,
            _ = shutdown.notified() => break,
        } {
            Ok(v) => v,
            Err(e) => {
                error!(error = %e, "metrics: accept failed");
                continue;
            }
        };

        let metrics = Arc::clone(&metrics);
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, &metrics).await {
                error!(error = %e, "metrics: connection handler failed");
            }
        });
    }

    info!("metrics endpoint stopped");
}

async fn handle_connection(
    mut stream: tokio::net::TcpStream,
    metrics: &PodseqMetrics,
) -> anyhow::Result<()> {
    let (reader, mut writer) = stream.split();
    let mut reader = BufReader::new(reader);
    let mut request_line = String::new();
    reader.read_line(&mut request_line).await?;

    let path = request_line.split_whitespace().nth(1).unwrap_or("/");

    let (status, body) = if path == "/healthz" {
        ("200 OK", Vec::new())
    } else {
        let mut buffer = String::new();
        encode(&mut buffer, &metrics.registry)?;
        ("200 OK", buffer.into_bytes())
    };

    let content_type = if path == "/healthz" {
        "text/plain"
    } else {
        "text/plain; version=0.0.4; charset=utf-8"
    };

    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );

    writer.write_all(response.as_bytes()).await?;
    writer.write_all(&body).await?;
    writer.flush().await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_metrics_registers_all_instruments() {
        let m = PodseqMetrics::new();
        // Verify all instruments are usable by recording a value.
        m.block_height.set(42);
        m.blocks_built.inc();
        m.da_publish_duration.observe(0.5);
        m.da_publish_errors_total.inc();
        m.da_time_flushes_total.inc();
        m.settlement_duration.observe(1.0);
        m.pending_blocks.set(3);
        m.sui_gas_balance.set(1_000_000_000);
        m.bridge_deposits_total.inc();
        m.bridge_withdrawals_total.inc();
        m.bridge_tokens_created_total.inc();
    }

    #[test]
    fn encode_produces_valid_prometheus_text() {
        let m = PodseqMetrics::new();
        m.block_height.set(100);
        m.blocks_built.inc();
        m.blocks_built.inc();

        let mut buffer = String::new();
        encode(&mut buffer, &m.registry).unwrap();

        assert!(buffer.contains("podseq_block_height"));
        assert!(buffer.contains("100"));
        assert!(buffer.contains("podseq_blocks_built_total"));
        assert!(buffer.contains("2"));
    }

    #[test]
    fn default_creates_usable_instance() {
        let m = PodseqMetrics::default();
        m.block_height.set(1);
    }

    #[test]
    fn full_node_gauges_are_registered() {
        let m = PodseqMetrics::new();

        let mut buffer = String::new();
        encode(&mut buffer, &m.registry).unwrap();

        assert!(buffer.contains("# TYPE podseq_deadline_status gauge"));
        assert!(buffer.contains("# TYPE podseq_deadline_overdue_seconds gauge"));
        assert!(buffer.contains("# TYPE podseq_settlement_height gauge"));
    }

    #[test]
    fn state_root_instruments_are_registered() {
        let m = PodseqMetrics::new();

        let mut buffer = String::new();
        encode(&mut buffer, &m.registry).unwrap();

        assert!(buffer.contains("# TYPE podseq_state_root_status gauge"));
        assert!(buffer.contains("# TYPE podseq_state_root_mismatches counter"));
        assert!(buffer.contains("podseq_state_root_mismatches_total 0"));
    }

    #[test]
    fn gas_topup_instruments_are_registered() {
        let m = PodseqMetrics::new();

        let mut buffer = String::new();
        encode(&mut buffer, &m.registry).unwrap();

        assert!(buffer.contains("# TYPE podseq_reserve_sui_balance_mist gauge"));
        assert!(buffer.contains("# TYPE podseq_gas_topups counter"));
        assert!(buffer.contains("podseq_gas_topups_total 0"));
    }

    #[test]
    fn settlement_abort_instrument_is_registered() {
        let m = PodseqMetrics::new();

        m.settlement_abort.inc();

        let mut buffer = String::new();
        encode(&mut buffer, &m.registry).unwrap();
        assert!(buffer.contains("# TYPE podseq_settlement_abort counter"));
        assert!(buffer.contains("podseq_settlement_abort_total 1"));
    }

    #[test]
    fn package_pointer_changes_instrument_is_registered() {
        let m = PodseqMetrics::new();

        m.package_pointer_changes_total.inc();

        let mut buffer = String::new();
        encode(&mut buffer, &m.registry).unwrap();
        assert!(buffer.contains("# TYPE podseq_package_pointer_changes counter"));
        assert!(buffer.contains("podseq_package_pointer_changes_total 1"));
    }

    #[test]
    fn block_gate_instruments_are_registered() {
        let m = PodseqMetrics::new();

        let mut buffer = String::new();
        encode(&mut buffer, &m.registry).unwrap();

        assert!(buffer.contains("# TYPE podseq_block_gate_status gauge"));
        assert!(buffer.contains("# TYPE podseq_block_gate_rejections counter"));
        assert!(buffer.contains("podseq_block_gate_rejections_total 0"));
    }
}
