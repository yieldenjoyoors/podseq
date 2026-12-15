# E2E tests

Three test suites, with different scope and infrastructure requirements.

## What is covered

| Test                 | What it verifies                                                                                                                                                                                                                                                                                                          | Stack                                    |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------- |
| `engine_integration` | `Engine::build` / `accept` / `finalize` advance the head on a real Reth node. Fast, deterministic.                                                                                                                                                                                                                        | Reth only                                |
| `bridge_bootstrap`   | The genesis predeploys (`BridgeFactory` at `0x…0010`, canonical SUI `Bridge` at `0x…0011`), the one-time bootstrap (initialize ×2 + `adoptBridge`), permissionless `createBridge` with duplicate rejection, mint nonce replay protection, burns, and the `BridgeCreated`/`WithdrawalInitiated` logs the relayer consumes. | Reth only                                |
| `full_stack`         | The real `podseq` binary produces blocks, user txs land on Reth, settlement advances on Sui, Walrus blobs decode, and the bridge relays both directions (deposit→mint, burn→withdraw). End-to-end.                                                                                                                        | Reth + podseq + Walrus daemon, public Sui testnet |

## Scope and limitations

### `engine_integration`

Brings up Reth in a container and drives the Engine API directly via
`podseq-engine`. No funded key needed; hermetic and deterministic.

### `bridge_bootstrap`

Same hermetic setup as `engine_integration`, plus a background Engine driver
that produces blocks so transactions confirm. Exercises the full L2 side of
the bridge against the real genesis predeploys — no Sui, no funded key.

### `full_stack`

Runs the production `podseq` binary in a second container alongside Reth and a
self-hosted Walrus daemon, with Sui pointed at public testnet. Requires a
funded Sui key for settlement gas. Without one it fails (not skips) so a
missing CI secret surfaces immediately.

- **CI**: set the `SUI_SIGNER_KEY` secret to a `suiprivkey...` string. The job
  runs on every PR; it is allowed to fail (`continue-on-error`) so public-
  testnet flakiness doesn't block merges.
- **Local**: drop the funded key into `docker/secrets/sui.key` (gitignored).

The test is slow (several minutes — real Sui checkpoint latency + Walrus
publication + bridge relay cycles).

### Self-hosted Walrus daemon

The full-stack stack runs its own `walrus daemon` (combined aggregator +
publisher, image `mysten/walrus-service:testnet`) instead of posting to the
public testnet publishers. The public daemons' WAL wallets drain between
operator refills, which fails every block POST with `500 could not find WAL
coins` — a third-party wallet we cannot refill. Our daemon pays for its own
stores from a wallet the test funds automatically at bring-up:

- a fresh wallet key per run (`walrus/sui_config/sui.keystore` in the workdir,
  the standard `FileBasedKeystore` format behind `SUI_CONFIG_DIR`) plus the
  Sui wallet config `walrus/sui_config/client.yaml` naming the container
  keystore path and activating the wallet address — the daemon's Sui
  `WalletContext` refuses to start from a bare keystore ("could not find a
  valid wallet config file", the 2026-12-03 bring-up failure);
- the daemon's own client config (`walrus/client.yaml`) pointing at that
  wallet config via `wallet_config: path:` (`ensure_client_config` injects
  the key into whatever it fetches or falls back to). The walrus binary
  resolves its wallet from `./sui_config.yaml` in its working directory or
  `~/.sui/sui_config/client.yaml` — never from `SUI_CONFIG_DIR` — so the
  wallet config must be named in the client config explicitly ("could not
  find a valid wallet config file" again on the 2026-12-05 compose-up, with
  the config sitting in the mount the whole time);
- SUI topped to the funding targets through the release-profile
  `faucet-refill` helper (one PoW payout per round, each grind bounded by
  the challenge's acceptance `windowSeconds` — a proof ground past the
  window is rejected stale, so hitting the bound re-rolls the challenge
  with `margin` 1, the quoted difficulty: the old margin 8 demanded proofs
  8x harder than the window could accept on CI hardware and every grind
  staled); a round whose faucet attempts exhaust against a drain/overload
  window consumes its budget slot but does not abort the refill — the
  round budget carries 2 slack rounds over the faucet-request minimum; after
  a payout the refill waits for it to land in the balance (checkpoint latency
  and the load-balanced RPC pool make a single immediate re-read race the
  payout), and the helper's per-round output is captured to
  `faucet-refill-output.txt` in the evidence dir on success and failure;
- WAL converted from that SUI by our own exchange-swap PTB
  (`e2e/walrus.rs::append_exchange_swap`): `SplitCoins(Gas)` materializes a
  SUI coin from the address balance, `wal_exchange::exchange_all_for_wal`
  swaps it 1:1, and the returned WAL coin transfers back to the wallet. The
  same PTB splits two spare self-coins and transfers them back to the sender
  untouched: the daemon's startup sub-wallet top-up signs its PTBs with the
  main wallet and its gas selection enumerates coin objects only (gas payment
  consumes them, so one per top-up PTB — send_sui, then send_wal). The
  official `walrus get-wal` cannot be used here: the faucet pays into the
  address BALANCE (the accumulator gas model), and the walrus client's coin
  selection enumerates coin objects, so get-wal fails with `could not find
  SUI coins` on a funded wallet (live-probed 2026-11-26);
- the daemon's internal sub-wallets refilled from the main wallet at startup
  and on low balance (`--n-clients 1`; `--gas-refill-amount` aligned with the
  2-SUI min balance so one top-up reaches it — the 0.5-SUI default strands
  the sub-wallet under the minimum and the 1s-periodic refiller hammers
  failed top-ups). The WAL refill and min balance sit at 1 WAL, strictly
  below the funding target: the 2026-12-11 scheduled run moved the whole
  WAL holding into the sub-wallet at init, the main wallet then held no WAL
  coins, and the 1s-periodic refiller logged `could not find WAL coins`
  every second for the rest of the run — an error storm that drowned every
  other signal in the compose logs. The funding phase now also prints the
  post-swap WAL balance so a drained swap is visible in the log.

Sizing: Walrus bills the encoded size of a blob (erasure coding plus a fixed
64 MB of metadata per blob), and `walrus info` on current testnet prices a
store's metadata at 0.0003 WAL per epoch — a run's ~30 stores at 3 epochs
cost well under 0.1 WAL. The targets live in
`e2e/walrus.rs::FundingTargets` (3 WAL + a 1 SUI gas floor + 2 materialized
3-SUI top-up coins per run, 10 faucet rounds from an empty wallet); the WAL
target must stay strictly ABOVE the daemon's `--wal-refill-amount` (1 WAL)
so the main wallet keeps a standing reserve.

Two walrus-side behaviors the run must tolerate, both documented at
docs.wal.app:

- A blob expires at the BEGINNING of its end epoch, and testnet epochs last
  1 day, so `epochs = 1` put every run one daily boundary away from losing
  its blobs mid-run. The e2e stores for 3 epochs; at current pricing the
  margin is noise.
- Storage nodes process registration events asynchronously; in a node-lag
  window every store answers `the blob has not been registered or has
  already expired` for minutes while the registration is verifiably on-chain
  (`walrus blob-status <id>` — verified exactly this way against the
  2026-12-11 scheduled run: registration tx present, expiry epoch 610, all
  stores rejected for 3+ minutes). The DA publisher retries forever with
  capped backoff, so the run heals on its own; the harness's FIRST
  settlement wait is budgeted at 15 minutes (`podseq_e2e::SETTLE_FIRST_WAIT`)
  to outlast such a window, and its bail message carries the DA-leg summary
  (`podseq_e2e::da_leg_summary`) naming the count and last publish error.
  Later waits stay tight — the storm class only applies to the first flush.

### Operator-key run budget

The funded settlement key (`SUI_SIGNER_KEY` / `sui.key`) is refilled to a
measured run budget before the stack starts
(`e2e/run_budget.rs::operator_run_budget_mist`, 6 SUI today): the auto-deploy
publish alone budgets 1.254 SUI on current testnet (observed 2026-12-10: the
node retried `insufficient SUI balance .. required budget 1254862400` for
15 minutes because the key sat at 0.287 SUI under the old 0.1 SUI
threshold), a ~17-minute course adds ~500 settles at 4.55M MIST each, and
the drill legs (relay deposit/withdraw, forced-tx submit, window narrow,
exit request/redeem/skip) measure ~0.02 SUI — times a 1.5x margin, rounded
up to whole SUI because the faucet pays 1 SUI units. The refill passes the
derived round budget to the helper (`--max-rounds`), so a multi-SUI deficit
closes in one preflight instead of starving mid-course; the run's start
balance and budget are printed for the CI log.

Build the refill helper before running locally:
`cargo build --release -p podseq-e2e --bin faucet-refill`.

The bridge section runs after settlement is confirmed, reusing the same
deployed settlement package (so SUI gas is spent once, not twice). It generates
a fresh relayer EVM key, funds it from the genesis account, bootstraps the L2
bridge (factory `initialize`, predeployed token `initialize`, `adoptBridge`),
then verifies both directions:

- Sui `deposit<SUI>` → relayer mints the bridged ERC20 on L2.
- L2 `initiateWithdrawal` → relayer releases the locked SUI on Sui.

## Layout

```text
e2e/
├── Cargo.toml
├── lib.rs                       # Stack (Reth only) + FullStack (Reth + podseq) harnesses
└── tests/
    ├── engine_integration.rs
    ├── bridge_bootstrap.rs
    └── full_stack.rs
```

## Running locally

Requirements: Docker with the Compose v2 plugin.

```sh
# Fast, deterministic — no funded key required.
cargo test -p podseq-e2e --test engine_integration -- --test-threads=1 --nocapture
cargo test -p podseq-e2e --test bridge_bootstrap -- --test-threads=1 --nocapture

# Full stack: requires docker/secrets/sui.key (or SUI_SIGNER_KEY in env).
cargo test -p podseq-e2e --test full_stack -- --test-threads=1 --nocapture
```

Each test binds fixed host ports (`18745`/`18751`, `18845`/`18851`, and
`18545`/`18551`), so they must run serially (`--test-threads=1`); the
full-stack Walrus daemon publishes on `18761`.

## CI

The `e2e (engine only)` job runs the deterministic test on every PR. The
`e2e (full stack)` job also runs on every PR and fails if `SUI_SIGNER_KEY` is
unset; it runs the full-stack test (which includes bridge assertions) and is
allowed to fail so public-testnet flakiness doesn't block PRs. A daily scheduled
run re-runs it as blocking to catch silent regressions on `main`. See
`.github/workflows/ci.yml`.

## Startup evidence

Every `FullStack::start` measures its phases (wallet prep, client-config
fetch, faucet funding, image pull, compose up, Reth RPC/engine readiness,
Walrus daemon readiness) and writes them to `e2e-logs/<project>/phase-timing.txt`
next to this crate (override the directory with `PODSEQ_E2E_LOG_DIR`). On any
startup failure the compose logs join them as `compose-logs.txt`. Both stack
images are pulled explicitly before `compose up` (the `image-pull` phase), so a
registry failure names itself; a failed `compose up` writes its full stdout and
stderr plus `docker compose ps -a` to `compose-up-output.txt`. The Walrus
funding phase writes the refill helper's captured per-round output to
`faucet-refill-output.txt` on success and failure, so a slow or failed funding
window names its rounds instead of running silent (a 39-minute silent window
was the 2026-12-03 funding failure's only symptom). The CI job
uploads the directory as the `e2e-fullstack-evidence` artifact on every run, so
a red or timed-out job is diagnosable from the artifact even when the job log
is not readable.

## Loadgen baseline

The full-stack test ends with a bounded load phase (`e2e/loadgen.rs`): 1-wei
transfers at 25 tps for 20 s, each submission polled to its inclusion receipt
within a 30 s timeout. The phase gates structural regressions in the test
itself: nothing may fail, at least 80% of submissions must land, p95 inclusion
latency must stay under 30 s, and included tps must hold at 5 or above. This
section records where the numbers actually sit, so a sequencer change that
moves them is visible against a fixed reference instead of only against the
loose bounds.

Baseline, scheduled run of 2026-12-14 on `main` at `49bf592`
(run [49424570596](https://github.com/yieldenjoyoors/podseq/actions/runs/49424570596),
job `e2e (full stack)`):

```text
e2e: load phase — 25 tps for 20 s
e2e: load — submitted 487 included 487 failed 0 tps 23.3 p50 10191 ms p95 19064 ms max 20035 ms
```

How to read it:

- Included tps counts inclusions over the wall time, and the run window closes
  before the last submissions confirm, so 23.3 against the 25 target is the
  tail falling outside the window, not a shortfall: 487 of 487 landed, none
  failed.
- Latency measures submit to receipt observation, and the receipt poll runs in
  passes, so the percentiles include the poll cadence on top of block cadence.
  When the numbers move, check block time and pool admission first.

Re-run rule (from the mainnet plan): after any sequencer change that could
move block cadence, pool admission, or receipt polling, compare the new
scheduled-run load line against this section. Move the baseline only in a
commit that names the new run id.
