# Security review scope

The protocol is past the research stage: force inclusion, halt semantics,
independent full-node verification, and key rotation are landed, fuzzed, and
drilled in scheduled CI. The next planned gate is a security review of the
whole stack. This page is the reviewer's working surface: it maps each surface
to its code, states the invariants the code must hold, names what a finding
would look like, and records what existing verification already exercises so
findings land on the gaps rather than on re-deriving the map.

The K1–K4 labels are the repo's problem numbering for force inclusion,
halt/crash safety, independent verification, and key rotation. They appear
throughout these docs; see the [roadmap](./roadmap.md).

## Adversary model

Four classes, most powerful first:

- **The sequencer operator.** Trusted for liveness — ordering, DA posting,
  relaying — but not for users' funds. The inbox, exit queue, and halt
  semantics exist to bound a misbehaving or stalled operator: a censoring
  sequencer halts the chain, the halt opens the escape path, and escapes
  settle without the sequencer. The standing question for every surface: if
  the operator turns adversarial mid-flight, what can they still steal,
  freeze, or fork?
- **A key thief.** Whoever holds the hot settlement key can settle (and
  equivocation aborts make a fork attributable). Whoever holds an `OpsCap`
  can steer rotation and package upgrades. The custody design (K4) is built
  on keeping those two powers apart; the review should check that the
  separation is real, not just documented.
- **A lying data source.** A p2p peer or a Walrus aggregator serving
  fabricated or stale blocks. A full node must never let one move its head;
  the [block integrity gate](./contract.md#block-integrity) and the
  chain-anchored checks exist for that.
- **Crash and network failure**, not adversarial: at-least-once durability,
  idempotent resubmission, and state derived from chain data must return
  every crash interleaving to a correct chain.

## Surfaces

### Settlement and force inclusion (K1, K2)

Code: `move/sources/settlement.move` (2291 lines), `move/sources/inbox.move`
(965 lines). Design: [settlement contract](./contract.md), [force
inclusion](./force-inclusion.md#mechanism).

Invariants:

- `settle_as` accepts only `latest_height + 1` (`E_INVALID_HEIGHT`);
  re-submitting the current height with the same blob id is a no-op success;
  a different blob aborts `E_CONFLICTING_BLOB`. The idempotent path does not
  touch the inbox, so a crash retry can never trip the deadline gate.
- The frozen cap entrypoint (`settle`) aborts unconditionally
  (`E_ROTATED`); every live path goes through `rotation::assert_can_act` —
  the rotation authority, or the previous authority inside its grace window.
- `inbox::enforce_settle` advances the inclusion cursor and aborts
  `E_DEADLINE_EXCEEDED` when an included-by deadline has passed. That abort
  halts settlement chain-wide until the overdue transaction is included; a
  settle that covers it prunes the entry and reopens the gate.
- Deadlines are anchored at submit time on Sui's shared `Clock`
  (`deadline_ms = now + effective_window_ms`), and the check is O(1) — the
  oldest pending entry only. Timestamp regressions abort
  (`E_TIMESTAMP_REGRESSION`).
- The inclusion window is `OpsCap`-gated (`request_window_change`): a
  narrowing applies immediately and caps pending entries' deadlines at its
  new window, a widening stages behind a timelock, and both bounds abort
  out-of-range values (`E_WINDOW_OUT_OF_BOUNDS`, `E_DELAY_OUT_OF_BOUNDS`).
  The hot settle key cannot shrink or widen the window.
- `commit_state_root` is tip-only (`E_STATE_ROOT_HEIGHT`), same-sender as
  settle, identical-root no-op, and a different root aborts
  (`E_STATE_ROOT_CONFLICT`) — the header carrying the root is signed and in
  the blob, so the mismatch is an attributable equivocation.

Attack surface: settle authority (can a non-authority sign a settle?), cursor
regression (`E_CURSOR_REGRESSION`, `E_CURSOR_TOO_HIGH`), window manipulation
from the hot key, deadline arithmetic around clock adjustments, equivocation
that would not be attributable.

**Reviewed 2027-01-01 (deadline arithmetic).** The attack: every deadline
consumer reads only the oldest pending entry — `enforce_settle`'s abort, the
exit queue's `halt_expired_deadline`, the full-node verifier's snapshot, and
the fuzz oracles — justified by "deadlines are non-decreasing in nonce
order". The comment credited the monotone clock, but the real requirement is
on the window: a narrowing applies immediately, so an entry submitted under
the old (wider) window carries a later deadline than the entries submitted
after it. Behind that boundary a younger entry's deadline could pass with
nothing expiring — the settle passed the oldest check, the exit queue stayed
locked, the full-node verdict stayed `Active` — the force-inclusion
guarantee silently off for every post-narrowing entry until the older
boundary entry was included. Any honest narrowing with pending entries
creates the shape; a censoring sequencer exploits it against the entries it
wants to suppress. Fix (same day): the narrowing caps every pending entry's
deadline at `now + new_window_ms` (`inbox::cap_pending_deadlines`, one
O(pending) pass in the rare `OpsCap`-gated steering path, never in settle).
Deadlines only ever move earlier — fail-safe direction — and the
submit-time-deadline guarantee the old test pinned is reversed deliberately:
protecting the pre-narrowing entries' long deadlines was exactly what voided
the guarantee for the entries behind them. The O(1) oldest-entry read stays
sound for all four consumers with no Rust-side change; the full-node drill's
narrow lands on a drained inbox, so its cap is a no-op and the drill is
unchanged.

The second arithmetic seam reviewed, accepted as designed: the on-chain
abort compares against the settled block's timestamp, which the sequencer
chooses. A sequencer lagging its own block timestamps defers the on-chain
abort indefinitely while real time passes — but the two consumers that
matter read Sui's `Clock`, not the L2 timestamp: the exit queue unlocks on
`Clock` alone, and the full-node verifier classifies against `Clock` with
its own margin. `E_TIMESTAMP_REGRESSION` bounds backward motion, and a
lagging-timestamp settle is visible in the settled DA header. The on-chain
abort is a backstop, not the teeth; accepted with that reasoning recorded.

Verified by: in-module Move tests, the `settlement_deadline`, `tracker_gate`,
and `settle_routing` fuzz targets, the scheduled-e2e halt drill (the gate
holds, the chain halts, inclusion reopens it), and the monitoring leg, which
asserts `PodseqForceInclusionHalt` against a live Prometheus. The 2027-01-01
chunk adds the cap tests: the capped deadline halts at its expiry, the cap
keeps the sequence non-decreasing, and a narrowing on a drained inbox leaves
fresh submissions on the narrowed window.

### Bridge (vault and relayer)

Code: `move/sources/bridge.move` (821 lines), `solidity/src/` (predeploy
factory + `Bridge.sol`), `crates/node/src/bridge.rs` (relayer). Design:
[bridge](./bridge.md#trust-model).

Invariants:

- Deposits land in per-coin-type reserves; release aborts
  `E_INSUFFICIENT_LIQUIDITY` when the vault cannot cover the burn-backed
  amount.
- Mints require a strictly increasing Sui deposit nonce, so supply cannot
  inflate without a real deposit; the relayer confirms each mint by receipt
  before advancing its cursor, and re-syncs the cursor from
  `lastMintedDepositNonce`/`mintedAny` on startup, so a revert is retried,
  never skipped.
- Withdrawals are idempotent on `(coin_type, l2_nonce)` via
  `processed_withdrawals`: a relayer crash between the Sui release and its
  cursor persist cannot release the same burn twice.
- Only factory-registered tokens can trigger releases (the relayer's log
  query is address-filtered); `createBridge` is permissionless with
  duplicates reverting, so a deposited coin type can always be represented
  on the L2 and burned back — deposits cannot strand.
- Release calls are authority-gated (`E_ROTATED`) like settle, so a rotation
  cannot strand an in-flight withdraw.

Attack surface: burn replay (nonce table), mint forgery, vault drain through
an unregistered token, coin types that strand, cursor desync after partial
failure.

Verified by: the CI hermetic leg (`bridge_bootstrap` against a real Reth:
genesis predeploys, one-time bootstrap, mint and withdrawal surfaces,
`BridgeCreated` log rebuild) and the full-stack run, which drives a Sui
deposit → L2 mint → L2 withdrawal round trip every scheduled run. The
cursor-persistence crash windows are unit-tested on both sides of the seam:
the relayer's cursor file is written atomically (temp file + rename), a
torn or hand-corrupted file moves aside as `bridge_cursors.corrupt` with
the rewind logged, and the Move tests pin the release window the
`processed_withdrawals` table exists for (replay no-op per
`(coin_type, l2_nonce)`, key independence across coin types sharing an L2
nonce, the over-reserve abort). The release/persist interleaving itself is
drilled live (2026-12-31): the relayer-kill drill arms a fault injector
(`PODSEQ_BRIDGE_CRASH_WITHDRAW_NONCE`, disarmed by a marker file the drill
copies into the stopped container before restarting) that exits the
process after a release confirms on Sui but before the withdrawal cursor
persists, then requires the restarted relayer to replay the release as a
`processed_withdrawals` no-op — `withdraw_nonce` and the recipient's SUI
balance stay at exactly-once — advance the cursor past the burn log,
resume settlement, and relay a fresh withdrawal end to end. The drill
lives in the full-stack test (`e2e/tests/full_stack.rs`), riding every
scheduled run; lifting it into the soak cadence is a follow-up. The
mint/persist interleaving is drilled the same way (queued branch): a second
injector (`PODSEQ_BRIDGE_CRASH_MINT_NONCE`, its own disarm marker so the
two drills cannot silence each other) exits the process after an L2 mint
confirms but before the deposit cursor persists, and the restarted relayer
must resync the deposit cursor from the token's on-chain mint cursor — the
"deposit already minted; syncing cursor" branch — instead of re-sending:
the recipient's L2 balance and the token's `lastMintedDepositNonce` stay at
exactly-once, the deposit cursor advances past the armed nonce, settlement
resumes, and a fresh deposit mints end to end.

### Exit queue (the escape path)

Code: `move/sources/exit_queue.move` (3091 lines, the largest module). Design:
[exit queue](./exit-queue.md#the-unlock-condition).

Invariants:

- The queue unlocks only on the chain's own halt:
  `halt_expired_deadline` reads the `Inbox` and the `Clock` and nothing
  else, and requires the oldest pending deadline to be overdue by more than
  the ten-minute halt margin. The margin dominates legitimate settle lag
  (the DA batch flush alone can hold a block for two minutes), so the gate
  cannot open on a healthy chain. Unlocking late is the safe direction.
- Balance proofs verify against state roots anchored on Sui; malformed or
  mismatched proofs abort (`E_ROOT_MISMATCH`, `E_RLP`, `E_NODE_SHAPE`,
  `E_LINK`, `E_PROOF_SHORT`, `E_PROOF_EXTRA`, `E_PATH`, `E_ACCOUNT`), and
  requests abort `E_NOT_HALTED` while the chain is healthy.
- One request per L2 address. Position is `(height, seq)`; a later proof can
  only improve a position, never regress it — proofs are public chain data
  and anyone can produce one, so the rule makes foreign proofs useless.
- Redemption serves the queue in order, and a head that never redeems is
  demoted by a ten-minute valve, so strict order cannot become a veto.

Attack surface: proof malleability (short-node and link forgery in the trie
walker), position griefing through foreign proofs, valve timing, payout
authorization (the owner-signed redemption seam).

Verified by: the `exit_sign` fuzz target (the signing seam), in-module proof
tests, and the full-stack halt drill, which drives forced exits against a
halted settlement end to end.

### Key custody and rotation (K4)

Code: `move/sources/rotation.move` (892 lines), `crates/node/src/rotation.rs`,
`keyring.rs`, `block_signer.rs`, `gas.rs`. Design:
[cap rotation](./cap-rotation.md), including the [upgrade continuity
notes](./cap-rotation.md#upgrade-continuity-the-chain-published-active-package-id)
and the live rehearsal findings.

Invariants:

- Rotation is a two-step, timelocked transition: an authority or `OpsCap`
  holder pre-authorizes a target; only the target can claim
  (`E_CLAIM_TOO_EARLY`, `E_CLAIM_WINDOW_EXPIRED`); only the authority can
  cancel. Clocks anchor the windows, so object replay cannot rewind them.
- The never-zero-authorities invariant: the claim starts a grace window in
  which the previous authority can still settle and release, so authority is
  never absent and in-flight transactions survive the swap.
- Power separation: the hot key settles; steering (rotation requests, window
  changes, upgrades, package pointer) requires the object's bound `OpsCap`
  (`E_OPS_REQUIRED`, `E_OPS_MISMATCH`). Caps are entombed under steering
  custody at deploy, and the `UpgradeCap` ages through a restrict → freeze
  ladder on the operator's schedule.
- The node swaps its signing wallet in place at the confirmed adopt
  (`HotBlockSigner` over a shared adopt cell) without stopping block
  production or the relayer, and derives its role from chain state after a
  crash.
- Block signatures are anchorable: headers carry the signer's ed25519 public
  key, the signature commits to the header (so the key supply is trusted),
  and the full node checks that the key's Sui address
  (`blake2b256(0x00 || pubkey)`) is in the `RotationState` the chain
  publishes. The static `signer.sequencer_pubkey` covers pre-wire blobs.
- The active package pointer is a Registry dynamic field keyed by a raw
  `vector<u8>` (stable across upgrades), written under `OpsCap` — following
  it adds no trust, because the same custody that moves the pointer could
  upgrade the package outright.

Attack surface: claim/timelock races, grace-window abuse after key loss,
OpsCap minting for the wrong object, entombment skipped on a deployment, and
the header-carries-key reasoning itself — the one place where full-node
verification trusts a sequencer-supplied value, and only because the
signature commits to it.

**Reviewed 2026-12-30.** The attack: the carried key is sequencer-supplied,
so a reviewer tries to make a full node accept a block under a key the chain
never authorized. What held: the signing message commits to the carried key
(a swapped-in key fails the signature check), the anchor is fail-closed on
every miss (unknown key, missing rotation state, degraded feed read all
reject), unsigned blocks are rejected outright, and there is no
cross-interpretation ambiguity in the keyless/keyed signing-message split
(keyed messages are a strict superset; neither can stand in for the other).
What broke — a liveness finding, fail-closed: the anchor reads the signer
set *at the clock's now* (`accepted_block_signers`: authority plus the
previous authority inside its grace window), and `RotationState` keeps no
history. Once a key's grace expires one rotation later, blocks from its era
can never satisfy the anchor again, and the settled-DA sync verified every
height against it — so a full node joining after two rotations (or resuming
more than one grace window behind) stalled permanently at the first
middle-era height. The static pin covers only the era of the key it names,
so a config repoint cannot paper over it. The scheduled chain never hit this
because every e2e run deploys a fresh package; a long-lived chain (the soak,
mainnet) accumulates rotations. Fix (same day): the anchor is now
path-scoped (`AnchorMode`). Settled DA heights verify the signature under
the carried key but treat the chain anchor as attribution — a miss (or a
degraded read) logs the key and continues, because the height's
authorization comes from `settle` committing its blob id under `SettlerCap`,
not from the header signature. Unsettled p2p announces keep the strict
anchor: peers are not the finalization authority, and a key outside the
current signer set has no business announcing unsettled heights. Declined
alternative: a signer-history table in `RotationState` (a package upgrade)
would restore strict settled-era anchoring, but `settle` already authorizes
the blob content, so the added state buys nothing the settled path needs.
Residual: a stolen key that has fully rotated out can no longer produce
accepted blocks anywhere (strict p2p anchor), and its signature on a
*settled* height now surfaces as an attribution warning rather than a
rejection — the state-root comparison still gates that height's content.

Verified by: the `rotation_state_machine` fuzz target (every old-key/new-key
interleaving is a valid sequential history or a clean abort), two live
rotation cycles on testnet (2026-11-14), the scheduled full-stack
rotation drill, which requires settlement to continue under the swapped key
and the full node to apply post-swap heights with no config repoint, and the
anchor unit tests — including the settled/p2p split: a settled height from
an expired signer era still verifies, the same announce over p2p is
rejected, a bad signature under the carried key rejects in both modes, and
a degraded anchor read fails a strict height without failing a settled one
(2026-12-30 review chunk).

### Sequencer crash paths (K2)

Code: `crates/node/src/runner.rs`, `store/`, `inbox.rs`, `carrier.rs`,
`crates/core`. Design: [store](./components/store.md), [carrier
drill](./force-inclusion.md#carrying-un-includable-submissions).

Invariants:

- At-least-once durability: a produced block is persisted and marked pending
  before finalization; the pending marker clears only after DA publish and
  settlement both succeed. Startup drains the pending set and re-submits
  orphaned heights.
- Combined with the settlement contract's idempotent re-submit, every crash
  interleaving between inbox read, block build, and settle persist lands as
  either a no-op or a clean retry — no double inclusion, no missed block.
- Bytes the pool rejects (undecodable, unsigned) cannot be included raw, so
  they cannot halt the chain by deadline; the sequencer instead signs a
  carrier transaction to the genesis-predeploy `Carrier` contract embedding
  the raw bytes. The `Carried` event is the inclusion record.
- The carrier key is shared with the bridge relayer; a carrier and a mint
  race one account nonce and the loser retries next pass.

Attack surface: pending-store corruption on startup, finalize twice, carrier
bypass (a submission shape that neither includes nor carries), keyring file
handling.

Verified by: `carrier_inclusion` and `tracker_gate` fuzz targets, the
full-stack carrier drill in scheduled CI, pipeline integration tests, and
store unit tests.

### DA store (Walrus)

Code: `crates/sui/src/wire.rs`, `blob_id.rs`, the node store, `WalrusConfig`.
Design: [Walrus and Sui](./walrus-sui.md), [mainnet
posture](./walrus-mainnet.md).

Invariants:

- Encoding is deterministic, so a settled batch pins to exactly one blob id:
  re-fetching returns the same bytes. A full node never self-heals a
  mismatch — a settled block that fails the gate latches the node, and the
  mismatch is attributable.
- The DA header binds the payload (parent hash, height, timestamp) and the
  engine verdict binds the executed post-state to the signed state root; a
  lying peer or aggregator cannot move a head.
- Blob lifecycle follows Walrus epochs (one day on testnet, fourteen on
  mainnet); retention extension is a runbook procedure, and the mainnet
  publisher is self-hosted with an auth token.

Attack surface: blob substitution (settled id vs served bytes), decode
ambiguity in the wire format, aggregator equivocation, retention expiry
before a verifier reads a height.

Verified by: `da_wire` and `block_integrity_gate` fuzz targets, the
full-stack DA leg (full nodes re-execute from settled blobs every scheduled
run), and the cost model in `walrus-mainnet.md`, checked against live
`walrus info` output.

### Full-node verification (K3)

Code: `crates/sui/src/deadline.rs`, `state_root.rs`, `inbox.rs`, `rotation.rs`,
`crates/node/src/full_node.rs` (`IntegrityGate`). Design:
[full node verification](./force-inclusion.md#full-node-verification),
[state roots](./contract.md#state-roots).

Invariants:

- A full node establishes the deadline verdict from Sui and Walrus alone,
  with no sequencer trust. The confirmation protocol separates a genuine
  verdict (`Active`), a raced settle (`InconsistentSnapshot`), and a
  violated deadline (`Violated`) — never a false halt.
- Every settled height is compared three ways: the DA header's state root,
  the node's own Reth execution, and the root anchored on Sui. A
  disagreement is a provable sequencer failure; the node counts
  `podseq_state_root_mismatches_total` and stops finalizing until an
  operator intervenes.
- Every applied block passes the integrity gate: header/payload agreement,
  head chaining, and a VALID engine verdict with hash binding. A rejected
  p2p block is skipped (peers are not the finalization authority); a
  rejected settled block latches, because re-fetch returns the same bytes.
- Carried block-signing keys anchor to the chain-published rotation state
  (see the custody surface). The anchor is path-scoped: settled DA heights
  verify the signature under the carried key and log the anchor's verdict
  (attribution), unsettled p2p announces are rejected on an anchor miss
  (gating). A settled height from an expired signer era syncs; the same
  block arriving over p2p does not.

Attack surface: monitor races around settle (the snapshot consistency
window), margin math (1-second monitor margin vs ten-minute on-chain
margin), integrity-gate field binding, and deadline cursor pruning.

Verified by: `deadline_confirmation` and `block_integrity_gate` fuzz targets
with independent oracles, the full-node misbehavior drill (a second node in
`mode="full"` verifies against a deliberately stopped sequencer; the verdict
moves 1 → 2 → 1, the cursor prunes, sync resumes), all green in scheduled CI
since 2026-12-17, and the alert rules exercised live by the monitoring leg.

## Verification inventory

| Layer        | What                                                            |
| ------------ | --------------------------------------------------------------- |
| Move unit    | In-module tests, `sui move build` + `sui move test` in CI        |
| Rust unit    | `cargo test --workspace --exclude podseq-e2e` in CI, CRAP-gated |
| Fuzz         | Nine targets in `fuzz/` (libFuzzer + ASan): `da_wire`, `settlement_deadline`, `rotation_state_machine`, `tracker_gate`, `settle_routing`, `block_integrity_gate`, `carrier_inclusion`, `deadline_confirmation`, `exit_sign`. Long campaigns clean (2026-12-15: all nine exit 0, zero new artifacts) |
| Integration  | `tests/pipeline.rs`, the hermetic e2e leg                        |
| Full stack   | Scheduled e2e-full: funding, compose-up, DA leg, forced-inclusion drill, carrier drill, settle, monitoring assertions |
| Live drills  | Rotation (claim → adopt → retire, full node syncing through the swap), halt drill with alert assertions, full-node misbehavior drill, carrier drill |
| Ops checks   | `promtool check rules` + compose config in CI, alert ruleset exercised live |

Findings that contradict the docs are as valuable as code findings: the fuzz
oracles are independent restatements of these pages, so a differential
failure means implementation or documentation drifted.

## Residual risks and open questions

Carried from [cap rotation](./cap-rotation.md#residual-risks-and-follow-ups)
and the mainnet plan:

- The single-sequencer trust for ordering and relaying is accepted by
  design; the escape path bounds fund risk but a halt is chain-down on
  purpose.
- `OpsCap` cold custody is operator discipline: the aging ladder only fires
  if someone runs it, and a lost `OpsCap` silently removes steering for that
  object.
- Pre-claim compromise of a current key can cancel pending rotations — a
  visible denial of rotation, not a takeover.
- The Walrus mainnet retention extension and recovery read are documented
  but not rehearsed against a live blob (no funded mainnet WAL on this
  host); scheduled for the deploy rehearsal.
- The soak runner is designed and unit-tested; the 14-day continuous soak
  waits on a long-lived docker host.
- Testnet protocol drift bit a publish once (stale CLI); the mainnet deploy
  procedure must pin the CLI release to the network's protocol version.
- The bridge vault's crash-recovery interleavings (double-release
  idempotency, cursor desync) are unit-tested, including the cursor file's
  torn-write recovery and the release replay window; live drills now cover
  both persist windows on the running stack, riding every scheduled run:
  the release/persist kill (2026-12-31, see the bridge surface) and the
  mint/persist kill (a crash between the L2 mint confirmation and the
  deposit cursor persist, where the restart must resync from the token's
  `lastMintedDepositNonce`/`mintedAny` instead of re-sending).
- The rotation and inclusion-window widening timelock staging paths are
  fuzzed and unit-tested; only the immediate narrowing is drilled live.

## Running the checks locally

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --workspace --exclude podseq-e2e --locked
sui move build && sui move test            # Move unit tests
cargo +nightly fuzz run <target> -- -runs=100000   # one fuzz target
```

The full-stack e2e and the bridge predeploy e2e need a docker daemon; CI
runs them (the bridge e2e in the hermetic leg, the full stack in the
scheduled run). The CRAP gate runs coverage with a fresh target dir and the
Makefile recipe, per the committed baseline. The mdBook build
(`mdbook build docs`) checks nothing about anchors; the site build does, so
scan each changed page's anchor links against its headings before landing
docs changes.
