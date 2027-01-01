# Runbook (v1)

Operator procedures for a live podseq stack: what healthy looks like, how to
respond to each alert, and the halt / recovery / rotation / upgrade flows.
Configuration and first deploy are covered in [Node Setup](./setup.md);
metric semantics in [Metrics](./metrics.md); key-rotation design in
[Cap Rotation](./cap-rotation.md). This page is the bridge between those:
what an operator actually does, in what order, and how to tell it worked.

Everything here is written against the shipped binaries (`podseq start`,
`podseq status`, `podseq keyring …`), the compose stack in `docker/`, and the
alert set in `docker/prometheus-rules.yml`. The stop / restart flows were
validated end to end by the full-node halt drill (`e2e/tests/full_stack.rs`,
CI green since 2026-12-17).

## Daily health check

Five minutes, same order every time:

1. `podseq status` — chain height advancing, settlement cursor sane.
2. `podseq_block_height` **and** `podseq_settlement_height` both advancing
   (block production and settlement are separate failure domains; either can
   stall alone).
3. `podseq_deadline_status = 1` (active) on the full node, and
   `podseq_deadline_overdue_seconds` near zero.
4. `podseq_state_root_status = 1` (verified) on the full node.
5. `podseq_sui_gas_balance_mist` above the refill threshold (the sequencer
   refills automatically; verify the refiller is keeping up via
   `podseq_gas_topups_total` moving when it should).
6. No firing alerts in the monitoring profile (`docker compose --profile
   monitoring up prometheus`, UI loopback-only: 9090 testnet / 9190 mainnet).

## Alert response matrix

| Alert | Severity / owner | Meaning | First response |
|---|---|---|---|
| `PodseqTargetDown` | critical / full-node-ops | Scrape target unreachable | Check container up (`docker compose ps`), then restart the leg; see [Recovery](#recovery). |
| `PodseqSettlementStalled` | critical / full-node-ops | `settlement_height` not advancing | Read the sequencer log: settle errors vs no new blocks. DA failures → [DA](#da-publish-failures); Move aborts → [Aborting](#settlement-aborting); no gas → [Refill](#refilling-the-settlement-key). |
| `PodseqForceInclusionHalt` | critical / full-node-ops | `deadline_status = 2` (halted) | Expected if you stopped the sequencer yourself. Otherwise: sequencer down involuntarily — treat as an incident, see [Halt](#halt-semantics). |
| `PodseqDeadlineOverdueDeep` | critical / full-node-ops | Oldest forced entry deeply past deadline while active | Sequencer alive but not settling forced entries: capture logs immediately, this is the case the tracker gate exists for. |
| `PodseqDeadlineMonitorBlind` | warning / full-node-ops | `deadline_status = 4` (read error) | Full node cannot read the inbox from Sui — check Sui RPC reachability; reads retry, the halt path stays conservative. |
| `PodseqDeadlineMonitorDisabled` | warning / full-node-ops | `deadline_status = 0` | Monitor disabled in config; re-enable (`sui.inbox_id` unset or monitoring off) — running without deadline verification is not a supported posture. |
| `PodseqStateRootMismatch` | critical / full-node-ops | Settled state root ≠ locally computed | **Security signal.** Freeze writes, preserve the full node's data dir and evidence, escalate — do not "fix" by restarting blindly. |
| `PodseqStateRootMonitorBlind` | warning / full-node-ops | `state_root_status = 4` | Same shape as DeadlineMonitorBlind: Sui/Walrus read path. |
| `PodseqBlockGateLatched` | critical / full-node-ops | Integrity gate latched (`block_gate_status = 2`) | A block failed applied-integrity verification. Preserve state, compare against the sequencer's blocks, escalate. |
| `PodseqSettlementAborting` | warning / full-node-ops | Contract refused settles (`settlement_abort_total` rising) | Read the abort class in the sequencer log; `E_DEADLINE_EXCEEDED`-class aborts mean a deadline the gate should have refused — capture and escalate. |
| `PodseqDaPublishErrors` | warning / sequencer-ops | Walrus publish attempts failing | Check the publisher endpoint / wallet funding; batch flush will buffer blocks meanwhile (`batch_flush_ms`). |
| `PodseqSettlementKeyLow` | warning / sequencer-ops | Settlement key below the reserve | Auto-refill should fire; if it doesn't, [Refill](#refilling-the-settlement-key) manually. |
| `PodseqGasTopupsStalled` | critical / sequencer-ops | Balance below threshold and no top-up completing | Faucet/deposit source down or wallet exhausted — refill manually, then investigate the refiller. |

## Procedures

### Recovery

The sequencer is crash-safe by design: blocks are persisted before settle,
and a restart resumes from the stored cursor. To restart:

```bash
docker compose restart podseq
```

What you will see, in order (validated by the halt drill): the full node
flips `deadline_status` back 2 → 1; the settle cursor advances past the
frozen value (late inclusion of anything submitted during the outage); the
inbox cursor prunes settled nonces. If the restart does not produce this
sequence, stop and capture evidence — do not wipe the data directory.

### Halt semantics

You can stop the sequencer deliberately (`docker compose stop podseq`). What
the chain guarantees while it is down (this is the K2 contract, drilled in
CI):

- Forced-inclusion submissions keep landing **on Sui** — users submit
  carriers through the pool's escape hatch; inclusion is recorded on the
  settlement chain regardless of the sequencer's state.
- Full nodes verify the deadline from chain data alone and flip
  `deadline_status` to 2 (halted) within the configured window — no sequencer
  trust required.
- On restart, the sequencer includes everything that was force-included
  during the halt before producing fresh blocks.

The drill narrows the operator window to its 60 s minimum via the
OpsCap-gated `request_window_change` before forcing the entry — the same
entry point an operator uses to legitimately change halt windows.

### Rotating the settlement key

Key rotation is OpsCap-gated on-chain (steering is separate from settling —
an attacker with the settle key cannot rotate, and vice versa). Two shapes:

- **Hot (watcher):** the sequencer holds a staged key at
  `sui.rotation_key_path`. The ops-cap holder stages the successor on chain
  (`rotation::submit_request`, both objects in one PTB, minimum timelock 10
  minutes); the node's rotation watcher polls the chain state, claims at
  eligibility, swaps the running signers in place, and retires the previous
  authority one poll later. No restart, no missed block. The staged key must
  be funded for gas before eligibility (it signs every later settle).
- **Cold (restart):** stage the successor on chain with the ops cap, then
  restart the sequencer with the new key in `[signer] key_path`. The
  watcher's chain-derived roles make a restart mid-window safe — it resumes
  in the correct role.

Verify after the claim: `RotationClaimed` events on both objects, settlement
continues (`latest_height` advances), `deadline_status` stays 1, and every
full node keeps syncing (its `podseq_block_height` advances past heights
settled after the swap).

**Full nodes follow a rotation from chain data.** Blocks carry the signer's
ed25519 public key in the header; the full node verifies the signature
against that key and anchors it to the registry's rotation state — the
current authority, plus the previous authority inside its grace window.
`signer.sequencer_pubkey` stays the fallback for keyless blocks and for the
key it names. Two ordering rules:

- Upgrade every full node to a binary with carried-key verification BEFORE
  rotating. An older binary verifies against the static pin only and stalls
  on the first post-adopt block.
- The pinned key must be the key that held the authority before the first
  rotation the node follows; a full node joining later pins whichever key
  is currently the authority. `sui.settlement_package_id` must be set —
  without it the node rejects p2p announces that carry a non-configured
  key, and settled heights only warn that their carried keys cannot be
  anchored.
- The anchor gates unsettled p2p announces but only attributes settled
  heights: a settled height signed by an expired earlier era (two or more
  rotations back) still syncs, with the anchor's verdict in the log.
  `RotationState` keeps no signer history, so the chain cannot strictly
  anchor past eras — the settled blob id committed by `settle` is the
  authorization for those heights.

### Upgrading the Move package

The current protocol makes the ceremony two transactions, all through the ops
cap: transaction one runs authorize → Upgrade → commit (origin-package
functions only — calls inside the upgrade transaction resolve against the
pre-upgrade version, so a function that only exists in the new build aborts),
transaction two advances the chain-published active-package pointer
(`set_active_pointer`) with the id from transaction one's effects. Once the
deployed build carries `commit_and_activate_pointer`, that call collapses the
pointer advance into transaction one and the ceremony is a single PTB again.
The Registry publishes the active package id on chain, and nodes follow it
(`sui.follow_package_pointer = true` by default — the sequencer re-reads it
per settle attempt, the relayer per relay pass; a failed read keeps the
current package and never pauses settling). The configured
`sui.settlement_package_id` stays the **origin** package id forever; never
edit it after an upgrade. Verify: `podseq_package_pointer_changes_total`
increments once on the first settle after activation, and settling continues
through the upgrade.

### Settlement aborting

`PodseqSettlementAborting` fires when the contract refuses a settle
(`podseq_settlement_abort_total` rising). The abort class is in the
sequencer log's settle error line, and the classes are not equally serious:

- `E_DEADLINE_EXCEEDED` — a settle reached the contract past a live
  forced-inclusion deadline. The tracker gate exists to refuse those locally
  before they cost gas; if one reaches the chain, capture the logs, the
  settle cursor and recent gate verdicts, and escalate immediately — the
  gate missed or skipped a deadline.
- Duplicate / replayed-settle aborts — a settle cursor rewound or persisted
  state regressed. Treat like a block-gate latch: preserve state, escalate,
  do not restart blindly.
- Anything else — capture the abort string and the block in question. A
  single abort right after crash recovery is expected noise (late inclusion
  of pre-crash entries is the designed path, and the halt drill exercises
  exactly it); what matters is whether the counter advances once or keeps
  climbing.

### Refilling the settlement key

The sequencer auto-refills from the configured source when
`sui_gas_balance_mist` drops below the reserve. Manual refill (the helper
the e2e stack uses, `--margin` bounded to the faucet proof window):

```bash
cargo run -p podseq-e2e --bin faucet-refill -- \
  --key <sui.key> --margin 1 --rounds 3
```

Funding target for a testnet deployment is 6 SUI standing budget (publish +
settle + drill legs, ×1.5 margin) — see the loadgen baseline in
`e2e/README.md`.

### DA publish failures

`podseq_da_publish_errors_total` rising: check `publisher_url` reachability
and the walrus daemon's wallet (the daemon resolves its wallet from the
`wallet_config.path` in its client config — not from `SUI_CONFIG_DIR`).
Blocks buffer for flush on size (`batch_size_bytes`) or age
(`batch_flush_ms`, 120 s default), so short Walrus outages are absorbed, not
fatal.

### Extending blob retention

The recommended mainnet posture buys four epochs (about 56 days) per blob, so
a DA blob stops being readable roughly two months after it is posted. A blob
expires at the beginning of its end epoch. Settlement keeps every height's
blob id forever; what expiry ends is a full node's ability to re-execute a
settled height from DA. The retention window is a verification-budget
statement (see Walrus on mainnet), and the monthly extension pass is what
keeps it true without paying two years of storage up front.

Run the pass monthly. List the blobs inside two weeks of expiry —
`walrus --context mainnet blob-status --blob-id <id>` prints the end epoch —
and extend the ones still inside your verification budget:

```sh
walrus --context mainnet extend \
  --blob-obj-id <BLOB_OBJECT_ID> --epochs-extended <N>
```

Two things bite:

- The command takes the blob's Sui object id, not the blob id. The sequencer
  records only the blob id (the value the settlement registry maps), so the
  object id must come from the publisher's store response
  (`newlyCreated.blobObject.id`) or from an explorer's blob page. Capture the
  object ids at post time; recovering them later is explorer paging work over
  thousands of blobs.
- The wallet that extends is the publisher's own wallet: it owns every blob
  the sequencer posts. Keep its keystore in the same custody set as the
  operator key.

Verify each extension with `blob-status`: the reported end epoch must move by
the extended count. Extension is priced at the then-current unit storage
price over the blob's billed units, so re-read `walrus info` before pricing a
pass.

### Soaking

The soak runner drives the stack continuously for the Phase-1 soak: the
rotation drill daily (K4), the halt/recovery drill weekly (K2), and a health
pass on an interval, all journaled to an append-only file.

```bash
cargo build --release -p podseq-e2e --bin soak
./target/release/soak --journal soak.jsonl --max-hours 336
```

Before starting: docker up, the funded Sui key in place (CI secret
`SUI_SIGNER_KEY` or `docker/secrets/sui.key`), and the key refilled — the
runner refuses to start under one run budget and otherwise leaves funding to
the node's gas watcher and the operator.

What it does, in order: brings the full stack up (sequencer, Walrus daemon,
and the full node, whose Active verdict is required before the first pass);
passes every `--interval-secs` (default 120) — the sequencer RPC must serve a
growing height, settlement must advance on chain (two stalled passes are a
failure; one is allowed for DA flush spacing), and the full-node verdict must
stay Active; runs at most one due drill per pass, rotation before halt; prints
the previous UTC day's digest at each rollover. A failed drill is re-run at
the next check, not a soak abort.

State lives in the journal only: restart the runner into the same cadence and
incident view with no stored state of its own. Incidents are runs of
consecutive failed passes; a passing pass closes one, and the exit code is
the Phase-1 exit signal — zero only when no incident is open at shutdown.
The final report (drill counts, health passes, incidents, span) is a fold
over the journal, so it survives crashes of the runner itself.

### Evidence discipline

Every operational action that touches the stack should leave an artifact:
compose command output (both stdout and stderr), `podseq status` before and
after, and the relevant log tail. The e2e harness writes these under the
evidence dir on pass **and** fail — copy the pattern for manual ops.

## What is validated vs. assumed

- **Validated in CI (live, full-stack):** stop → full-node halt verdict from
  chain data alone → restart → late inclusion → verdict back to active;
  forced-inclusion carrier flow through a fresh deploy; faucet-funded
  run budget; loadgen at 23.3 included tps (p95 19.1 s); the rotation drill
  — staging, claim → adopt → retire, settlement under the swapped key, and
  the full node syncing through the swap from chain data alone; the
  relayer-kill drill — a fault injector crashes the process inside the
  bridge release/persist window, and the restart must replay the release
  against `processed_withdrawals` exactly once, advance the cursor, resume
  settlement, and relay a fresh withdrawal (lands 2026-12-31; its first
  scheduled run is the acceptance signal).
- **Validated live against mainnet nodes (2026-12-26/27):** the Walrus
  mainnet client config resolves — `walrus info` prints the documented
  system state (epoch 46, 94 nodes, 1000 shards, unit price 0.0001 WAL) and
  `blob-status` returns clean stored/not-stored verdicts from this host.
- **Designed and unit-tested, not yet drilled live:** the soak runner
  (`e2e/bin/soak.rs`, [Soaking](#soaking)). Its decision core — the journal
  fold, the drill cadence, the incident accounting — is unit-tested; the
  drills it drives are the CI-validated ones. The continuous run itself
  waits for a long-lived docker host.
- **Modeled against live price points, not yet measured live:** mainnet-scale
  DA costs come from the billed-units model checked against `walrus info`'s
  example prices (epoch 46, see Walrus on mainnet). Real sustained traffic,
  the recovery read, and the retention-extension pass
  ([Extending blob retention](#extending-blob-retention)) await the Phase-2
  deploy rehearsal.
