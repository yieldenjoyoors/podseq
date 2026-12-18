# Metrics

Podseq exposes a Prometheus `/metrics` endpoint for monitoring sequencer health,
block production, DA/settlement performance, and bridge throughput.

## Configuration

```toml
[metrics]
enabled = true       # default: false
listen_addr = "0.0.0.0:9090"
```

When `enabled = false`, no HTTP server is started. The compose configs in
`docker/` ship it enabled, so the monitoring profile works without edits.

## Endpoints

| Path           | Description                         |
| -------------- | ----------------------------------- |
| `GET /metrics` | Prometheus text exposition format   |
| `GET /healthz` | Liveness probe (200 OK, empty body) |

## Metrics Reference

| Metric                               | Type      | Description                                                           |
| ------------------------------------ | --------- | --------------------------------------------------------------------- |
| `podseq_block_height`                | Gauge     | Current chain head height                                             |
| `podseq_blocks_built_total`          | Counter   | Total blocks produced since startup                                   |
| `podseq_pending_blocks`              | Gauge     | Blocks buffered in the finalizer channel                              |
| `podseq_sui_gas_balance_mist`        | Gauge     | Settlement key SUI balance in mistos                                  |
| `podseq_da_publish_duration_seconds` | Histogram | Walrus DA publish latency, observed per attempt (success and failure) |
| `podseq_da_publish_errors_total`     | Counter   | Total Walrus DA publish attempts that failed                          |
| `podseq_da_time_flushes_total`       | Counter   | DA batches flushed by `batch_flush_ms` age before the size threshold   |
| `podseq_settlement_duration_seconds` | Histogram | Latency of the successful Sui settlement RPC per block                |
| `podseq_settlement_height`           | Gauge     | Latest block height settled on Sui                                    |
| `podseq_settlement_abort_total`      | Counter   | Settle attempts the contract refused with a Move abort (any class)    |
| `podseq_package_pointer_changes_total` | Counter | Times the package id was repointed to the chain-published active-package pointer |
| `podseq_bridge_deposits_total`       | Counter   | Bridge deposits minted on L2                                          |
| `podseq_bridge_withdrawals_total`    | Counter   | Bridge withdrawals released on Sui                                    |
| `podseq_deadline_status`             | Gauge     | Force-inclusion deadline verdict: 0 disabled, 1 active, 2 halted, 3 violated, 4 read error |
| `podseq_deadline_overdue_seconds`    | Gauge     | Seconds the oldest pending forced transaction is past its deadline    |
| `podseq_state_root_status`           | Gauge     | Settled-state-root verification verdict: 0 disabled, 1 verified, 2 no anchor, 3 mismatch, 4 read error |
| `podseq_state_root_mismatches_total` | Counter   | Settled-state-root mismatches detected by this full node              |
| `podseq_block_gate_status`           | Gauge     | Applied-block integrity gate on a full node: 1 accepting, 2 latched   |
| `podseq_block_gate_rejections_total` | Counter   | Blocks rejected by the applied-block integrity gate                   |
| `podseq_reserve_sui_balance_mist`    | Gauge     | Gas reserve SUI balance in mistos (0 until the first read)            |
| `podseq_gas_topups_total`            | Counter   | Completed gas top-ups moved to the settlement key                     |
| `podseq_inbox_submit_failures_total` | Counter   | Force-inclusion pool submissions refused by the pool or lost in transport |
| `podseq_inbox_carriers_total`        | Counter   | Carrier transactions accepted by the pool: submissions the pool refused raw, carried onto the chain |
| `podseq_rpc_proxy_requests_total`    | Counter   | JSON-RPC requests forwarded by the RPC proxy                          |
| `podseq_rpc_proxy_limited_total`     | Counter   | JSON-RPC requests rejected by the RPC proxy rate limit                |
| `podseq_rpc_proxy_request_duration_seconds` | Histogram | Upstream round-trip latency for proxied JSON-RPC requests      |

> Sequencer-only metrics (`blocks_built`, `sui_gas_balance`, `bridge_*`, `da_*`,
> `pending_blocks`, `reserve_sui_balance`, `gas_topups`) read 0 on full nodes.
> `podseq_block_height` and `podseq_settlement_height` are written by both modes:
> the sequencer after each settle, the full node per sync poll. The deadline and
> state-root gauges are full-node reads and stay 0 on a sequencer.

## Alerting on sequencer failure

A full node verifies the chain from Sui and Walrus alone, so a stalled or
censoring sequencer is visible from its metrics without trusting any sequencer
endpoint. Three states are worth a page:

- Settlement stops advancing: `changes(podseq_settlement_height[10m]) == 0`.
  Blocks may still be produced over p2p, but nothing is being settled, so the
  chain cannot finalize.
- The deadline verdict leaves active. `podseq_deadline_status >= 2` means the
  oldest forced transaction blew its deadline: 2 is the correct halt, 3 means
  settlement ran past an expired deadline (the settle gate is broken). Past the
  10-minute halt margin the forced-exit path unlocks on-chain. This alert and
  the stall alert usually fire together; the deadline one carries the cause.
- The monitor goes blind: `podseq_deadline_status == 4` for a few minutes means
  Sui reads keep failing. The node keeps applying blocks but nothing is
  verifying them. `0` on a node meant to verify means `sui.inbox_id` is unset.
- The state-root verdict reports a mismatch: `podseq_state_root_status == 3`
  means a settled root disagrees with the node's own execution or with the
  on-chain anchor — a provable sequencer failure, not a stall. The node stops
  finalizing further heights (`podseq_block_height` goes flat while
  `podseq_settlement_height` keeps advancing) and nothing self-heals: an
  operator must resolve the divergence before the node (and the exit queue,
  which verifies against the anchored root) can be trusted again.
- The block gate latches: `podseq_block_gate_status == 2` means a settled
  block failed the integrity checks — the served data does not match the
  signed header, does not chain onto the node's head, or Reth rejected its
  execution. Like a state-root mismatch this is provable and does not
  self-heal. `podseq_block_gate_rejections_total` counts every rejection,
  including p2p blocks the node skipped without latching.

`podseq_deadline_overdue_seconds` gives the paging depth: it only grows past
the 10-minute margin while settlement stays stuck, so it separates a fresh
deadline miss from a chain that has been halted for hours.

The committed ruleset is `docker/prometheus-rules.yml`, checked by
`promtool check rules` in CI. It covers every page-worthy state in this
document: the verification verdicts from this section, plus the DA and
gas-funding signals from the sections below. Each alert carries a `severity`
and an `owner` label. The verification verdicts are `full-node-ops` (they
fire on a node reading Sui and Walrus on its own); DA and gas-funding alerts
are `sequencer-ops`.

| Alert | Severity | Fires when |
| ------------------------------------------- | -------- | ------------------------------------------------------------- |
| `PodseqSettlementStalled` | critical | `podseq_settlement_height` flat for 10 min |
| `PodseqForceInclusionHalt` | critical | the deadline verdict leaves active: 2 halted, 3 violated |
| `PodseqDeadlineOverdueDeep` | critical | overdue past the 10-minute window for 10 min |
| `PodseqStateRootMismatch` | critical | a settled root disagrees with local execution or the anchor |
| `PodseqBlockGateLatched` | critical | a settled block fails the integrity gate |
| `PodseqTargetDown` | critical | the metrics endpoint stops answering for 5 min |
| `PodseqGasTopupsStalled` | critical | balance under the floor with no top-ups for an hour |
| `PodseqSettlementAborting` | warning | the contract refused a settle call |
| `PodseqDaPublishErrors` | warning | Walrus publish attempts failing |
| `PodseqSettlementKeyLow` | warning | settlement key under the 500 SUI floor for 30 min |
| `PodseqDeadlineMonitorBlind` | warning | deadline verdict stuck at read-error (4) for 5 min |
| `PodseqStateRootMonitorBlind` | warning | state-root verdict stuck at read-error (4) for 5 min |
| `PodseqDeadlineMonitorDisabled` | warning | deadline verdict stuck at 0 on a node meant to verify |

The `for` durations and window sizes match the prose above: a stall is judged
on a 10-minute `changes()` window, a blind monitor gets 5 minutes to recover
before paging, and the disabled-verdict alert waits 15 minutes because it
usually means a config mistake, not an outage.

## Keeping the settlement key funded

An empty settlement key stalls settlement, and on a full node that is
indistinguishable from censorship: the deadline gauges report a halt either
way. The gas watcher reports both balances every 15 minutes
(`podseq_sui_gas_balance_mist` for the settlement key,
`podseq_reserve_sui_balance_mist` for the reserve). With `sui.reserve_key_path`
configured it also refills: once the settlement key drops below
`sui.gas_min_balance_mist`, one PTB signed by the reserve key moves
`sui.gas_topup_amount_mist` over. A dose that would pull the reserve under
`sui.gas_reserve_floor_mist` is refused and warned about instead, and a failed
balance read never triggers a transfer.

Size the thresholds against your settle cadence. The measured cost is about
4.55M mist per settle (see the exit queue gas table), roughly 200 SUI per day
at a 2 s cadence, so the defaults (floor 500 SUI, dose 2000 SUI) hold days of
headroom and each refill lasts over a week. `podseq_gas_topups_total` counts
completed refills. A settlement balance pinned below the floor with a flat
counter means the reserve is drained and needs a human.

## RPC proxy

With `[rpc_proxy]` enabled (see
[setup](./setup.md#rate-limiting-the-public-rpc)), the proxy counts what it
forwards and what it rejects: `podseq_rpc_proxy_requests_total` increments per
forwarded call, `podseq_rpc_proxy_limited_total` per `429`. A limited counter
that grows under normal traffic means the rate defaults are too tight for real
users. A request duration pinned near 30 s means Reth is the bottleneck, not
the clients.

## Scraping

The compose files ship a `monitoring` profile. Prometheus scrapes the podseq
endpoint over the compose network and loads the committed rules:

```sh
docker compose -f docker-compose.yml -f docker-compose.testnet.yml \
  --profile monitoring up -d prometheus
```

The scrape config is `docker/prometheus.yml`. The UI publishes on localhost
only (no auth of its own): port 9090 on the testnet stack, 9190 on the
mainnet stack, which shifts every host port by +100 so the two stacks can run
monitoring at the same time. A pre-built Grafana dashboard config lives at
`grafana/podseq-dashboard.json`.

The rules are also exercised against a live stack: the full-stack e2e brings
this profile up mid-run, requires every committed rule to load and evaluate
clean, and requires the alerts the halt drill makes true — the sequencer
target going down, the full node's deadline verdict reaching 2 — to actually
reach `pending` in Prometheus, not just parse. The run writes
`monitoring-journal.txt` (rule count + observed alerts) into the
`e2e-fullstack-evidence` artifact.
