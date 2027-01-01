# Force inclusion

Force inclusion gives every user an escape hatch from a censoring sequencer. A user
who cannot get their L2 transaction included through the normal path submits it to a
shared inbox contract on Sui. The sequencer must then include the transaction in an L2
block before a deadline, or the chain halts: the settlement contract refuses further
`settle` calls until the transaction is included.

The inbox lives in `move/sources/inbox.move`, next to `settlement.move`. This document
records the design decisions behind it.

## Mechanism

1. **Submit.** Anyone calls `inbox::submit` with raw EVM transaction bytes. The inbox
   assigns the transaction a strictly increasing nonce and stores it with a deadline:
   `deadline_ms = clock.timestamp_ms() + INCLUSION_WINDOW_MS`. Sui's shared `Clock`
   provides the timestamp, so the deadline is consensus truth and not a
   client-supplied value.
2. **Include.** The sequencer polls the inbox (the Sui gRPC read API has no event
   query, so it reads nonces the same way the bridge relayer reads deposits: by
   fetching each nonce's dynamic-field object). It submits the transaction bytes to
   Reth's transaction pool and tracks which built block contains them.
3. **Settle.** Every `settle` call now carries two extra values: the timestamp of the
   block being settled, and an inbox cursor, the count of inbox transactions
   included in settled blocks. The contract advances the cursor, removing covered
   entries, and then checks the deadline of the oldest remaining entry.
4. **Halt.** If the oldest pending entry's deadline is older than the settled block's
   timestamp, `settle` aborts with `E_DEADLINE_EXCEEDED`. No state change lands, so
   the abort repeats on every retry until the transaction is included: the halt is
   not a one-shot flag but the persistent shape of the state until inclusion
   happens.

## Design decisions

### Deadlines anchor on block timestamps, not settle-time wall clock

The naive check compares the deadline against the wall clock when `settle` runs. That
check fails in a specific, realistic scenario: a Walrus outage. Blocks keep building
during a DA outage (production never blocks on DA), and forced transactions are
included in those blocks on time. When Walrus recovers, the backlog settles minutes
or hours after the deadline. A wall-clock check would halt the chain for transactions
that were included on time.

So the check compares `deadline_ms` against the **timestamp of the block being
settled**, which the sequencer passes to `settle`. A transaction included in any
block whose timestamp precedes its deadline is on time, no matter when that block
settles.

Both sides of that comparison are epoch milliseconds. The L2 header carries unix
seconds, so the sequencer converts before building the settle call; raw seconds
would sit under every millisecond deadline and the abort would never fire.

The sequencer supplies that timestamp, and Move cannot read Walrus to verify it. The
mitigation is attribution: the timestamp is verifiable against the block header in
the blob that `settle` commits to, and a mismatch is an equivocation signed by the
settlement key. The contract also enforces that timestamps never regress
(`last_settled_ts` on the inbox), so a sequencer cannot rewind time with each call.

### Late inclusion self-heals

`settle` advances the cursor before checking deadlines. An expired entry that the
cursor covers is removed first and never triggers a halt. This is deliberate. The
purpose of force inclusion is that the transaction gets in, not that the sequencer is
punished; a user whose transaction lands one batch late is served. The halt exists
for transactions that are never included.

A side effect is that a "halt" is really a settlement pause: the sequencer can
always end it by including the overdue transaction. Blocks continue to build in the
meantime, and full nodes observe the settlement stall directly on chain.

### Halt state is derived, not stored

An aborting Sui transaction has no effects, so a `halted` flag written in the
same transaction that aborts would be rolled back with it. Instead, halt is the
derived state "the oldest pending entry is expired". Deadlines never change,
block timestamps never regress, and an entry can only leave the table via the
cursor, so the condition is naturally sticky. The inbox exposes it directly:

```move
public fun oldest_pending_deadline(inbox: &Inbox): Option<u64>
```

returns the deadline of the oldest pending entry, or `none` when the inbox is
empty. On chain, a halt is visible as settlement stalls and as `settle`
transactions reverting with `E_DEADLINE_EXCEEDED`; the expired entry itself
stays readable in the inbox.

### One-way module dependency

`settlement.move` calls into `inbox.move` (`enforce_settle` advances the cursor and
checks deadlines as part of `settle`). `inbox.move` depends only on `sui::clock` and
`sui::table`. Anchoring submit-time deadlines on the settlement registry instead
would create a module cycle, which Move forbids, and anchoring on block heights
would require reading the registry from `submit` for the same result.

### The deadline check is O(1)

Nonces are assigned in submission order and deadlines are computed from a monotonic
clock, so deadlines are non-decreasing in nonce order. Only the oldest pending entry
can be expired. The check borrows exactly one table entry.

### Window sizing

`INCLUSION_WINDOW_MS` is 600000 (10 minutes). At the default 2 s block time that is
roughly a 300-block budget. The window must absorb the sequencer's poll interval,
block build time, and DA batch lag, which under low traffic is bounded by the batch
flush timeout, not by byte thresholds. A window too tight halts the chain under
load; too wide weakens the escape hatch. 10 minutes keeps halts rare while capping
censorship at 10 minutes per transaction. It is the default, not a permanent value:
operators can adjust it (see the next section).

### Adjusting the window

The window lives in a dynamic field of the `Inbox`. `Inbox` is a public struct, so
its layout froze at publish; keeping the window off-struct means existing objects
keep the constant default until an operator changes anything.

`settlement::request_window_change` moves it, and the Registry's `OpsCap` — the same
cold-custody capability that steers key rotation — is the whole check. The hot
sequencer key can settle but cannot move the window.

Narrowing and widening are asymmetric, because they are not equally dangerous:

- A narrowing tightens the escape hatch, so it applies in the transaction that sets
  it, and it caps every pending entry's deadline at `now + new_window_ms`. The cap
  keeps the deadline sequence non-decreasing in nonce order, which is the invariant
  the O(1) oldest-entry deadline gate rests on: an uncapped pre-narrowing entry
  would carry a later deadline than the entries behind it, and their expiry would
  hide from every deadline consumer (the settle gate, the exit-queue unlock, the
  full-node verdict — all read only the oldest pending entry). Deadlines only ever
  move earlier, so the direction is fail-safe; narrow on a drained inbox and the
  cap is a no-op.
- A widening weakens the escape hatch, so it stages behind a timelock (10 minutes to
  7 days, the rotation bounds) and applies from its effective time on without any
  further transaction. A mis-staged value can be cancelled before it lands; a
  narrowing that lands while a widening waits supersedes it.

The effective window is derived, not stored: `inbox::effective_window_ms` returns an
elapsed staging, else the override, else the constant. Full nodes compute the same
value from chain data alone. The sequencer's block-budget gate re-reads the window
on every inbox sync and re-derives its deadline budget from it, so the local gate
follows the chain instead of assuming 10 minutes; a degraded window read keeps the
previous budget, since the settlement gate must never pause on transport errors.

## Objects and API

| Object  | Type   | Purpose                                                         |
| ------- | ------ | --------------------------------------------------------------- |
| `Inbox` | Shared | Nonce table of pending transactions, cursor, `last_settled_ts`. |

`inbox.move` has no capability object: `submit` is permissionless, and the cursor
only moves inside `settle`, which is already gated by `SettlerCap`.

```move
public fun submit(inbox: &mut Inbox, clock: &sui::clock::Clock, tx_bytes: vector<u8>)
public fun next_nonce(inbox: &Inbox): u64
public fun included_count(inbox: &Inbox): u64
public fun last_settled_ts(inbox: &Inbox): u64
public fun pending_at(inbox: &Inbox, nonce: u64): &PendingTx
public fun oldest_pending_deadline(inbox: &Inbox): Option<u64>
```

`settlement::settle` grows three parameters:

```move
public fun settle(
    _cap: &SettlerCap,
    registry: &mut Registry,
    inbox: &mut Inbox,
    blob_id: vector<u8>,
    height: u64,
    block_ts: u64,
    inbox_cursor: u64,
)
```

The idempotent re-submit path (same height, same blob) returns before touching the
inbox, so crash retries of an already-settled block can never trip the deadline
check.

## Submitting a forced transaction

The user-facing path is `podseq_sui::inbox`: `SubmitTargets { package, inbox }`
names the deployed package and the shared `Inbox`, and `submit_forced_tx`
builds, signs, and confirms the permissionless `inbox::submit` PTB (Inbox +
Sui `Clock` + raw transaction bytes) with the user's own key. No capability is
involved, and nothing client-side second-guesses the chain: an empty payload
aborts with `E_EMPTY_TX`, and the PTB's consensus timestamp stamps the
inclusion deadline the sequencer must meet.

```rust,ignore
use podseq_sui::inbox::{submit_forced_tx, SubmitTargets};

submit_forced_tx(
    "https://fullnode.testnet.sui.io:443",
    &user_key,
    &SubmitTargets { package, inbox },
    &raw_tx_bytes, // a signed L2 transaction, exactly as `eth_sendRawTransaction` takes it
).await?;
```

The full-stack e2e rides this path end to end: it signs a transfer, submits
the bytes to the inbox instead of Reth's pool, and requires the receipt to
appear on the L2 plus the settle cursor to record the inclusion on Sui — the
sequencer observes the entry through `get_object`, feeds the pool, and the
next settle carries the advanced cursor.

## Sequencer responsibilities

- Poll the inbox for nonces above the local cursor and submit them to Reth's pool.
  Failures are contained per nonce; see [un-includable submissions](#un-includable-submissions).
- Track which built block contains each forced transaction.
- Persist the inclusion cursor before the `settle` call that carries it, mirroring
  the pending-block store. A crash between inclusion and settle then re-derives the
  cursor from local block data, and the idempotent `settle` re-submit lands the
  same state.
- Audit every pending deadline at the settlement gate, not just the first tracked
  nonce. On chain, deadlines are monotonic in nonce order (each entry keeps its
  submit-time deadline), so the contract's own check can look at one entry. The
  sequencer's gate runs on block-budget proxies instead: each sync anchors
  `sync height + block budget`, and the budget is chain-derived, so an operator
  narrowing between syncs gives a nonce tracked later a smaller budget — and an
  earlier deadline height — than one tracked before it. A gate that stops at the
  first nonce would settle past a live deadline and leave the refusal to the
  contract's abort loop, burning roughly 1M MIST per refused settle until the
  overdue transaction is included. The gate therefore scans every submitted nonce
  and names the most overdue.
- Bound settlement lag: the on-chain inclusion cursor only advances on settle, so
  DA batches also flush by age (`walrus.batch_flush_ms`, default 2 min) and never
  wait indefinitely for the size threshold. With 5 flush opportunities inside the
  inclusion window (10 minutes by default), batching alone cannot push a
  settled-but-unrecorded entry past its deadline.
- Classify settle failures instead of retrying blindly. The execution status of a
  refused `settle` carries the Move abort's module and code, and the retry loop
  routes on it:
  - transient failures (RPC, keys) keep the exponential backoff;
  - `inbox` `E_DEADLINE_EXCEEDED` means the local gate view disagreed with the
    chain, so the loop re-checks the inclusion gate before the next attempt —
    once the overdue transaction is included, the gate reopens and the same
    bytes settle;
  - `settlement` `E_CONFLICTING_BLOB` or `E_STATE_ROOT_CONFLICT` is an
    attributable equivocation for the height. Resubmitting identical bytes can
    never succeed and every abort burns real gas, so the loop stops, leaves the
    pending marker for restart recovery, and raises
    `podseq_settlement_abort_total` — the full-node gates already page on the
    resulting settlement stall;
  - `settlement` `E_ROTATED` clears once the rotation watcher swaps the key;
    it retries like a transient failure.

### Fuzzing the settle routing

`settle_routing` (in `fuzz/`, libFuzzer + ASan) drives `settle_retry_loop`
against an independent model of the routing table above, over scripted settle
attempts drawn from the whole `SettlementError` space — every abort class by
module and code (`inbox` deadline, both `settlement` equivocation codes,
rotation, unknown aborts) plus the non-abort transports — with a scripted
inclusion-gate verdict per consult and a shutdown that can flip mid-run. The
oracle replays the documented routing with its own loop and compares the
outcome, the attempt count, `podseq_settlement_abort_total`, the backoff
sequence (doubling, capped), and the gate-consult log. A differential failure
means the implementation or this page drifted: an abort routed as transient,
an equivocation resubmitted (every abort burns real gas), a re-gate skipped
or run on a non-deadline failure, a wrong backoff step, or a recoverable
settle stopped.

### Fuzzing the tracker gate

`tracker_gate` (in `fuzz/`, libFuzzer + ASan) drives `InboxTracker` end to end —
sync, window refresh, inclusion marking, `halt_check`, the settle cursor —
against an independent model of the rules above, over a persistent marker store
and a scripted Sui transport that can change state and degrade between every
read. Three passes per input drive budget shifts across pass boundaries: track
under the wide window, narrow the on-chain window, then include through the
narrowed budget. The oracle restates the documented loop with its own state:
a successful window read swaps the budget while any transport failure keeps
the previous one, a failed inbox read tracks nothing, pruned entries skip and
retry, inclusion is terminal (a second inclusion at a different height is a
rejection, at the same height a no-op, an untracked nonce is corruption), and
the gate verdict audits every submitted nonce, naming the most overdue.

Ten corpus seeds pin the outcome classes: a plain halt, the budget shift that
names a later-tracked nonce (the regression class the audit fix closed), late
inclusion clearing the gate, a degraded window read keeping the budget, a
double-include rejection, a receipt-guard mark on an untracked nonce, a pruned
entry retried on a later pass, an elapsed and an unelapsed staged widening,
and a failed inbox read tracking nothing. Sensitivity is mutation-proven:
reintroducing the first-nonce break crashes the corpus on the budget-shift
seed, and the audited core passes it. The harness is deterministic — every
deadline is a block height and the transport is in-memory — so a differential
failure means the implementation or this page drifted: a missed audit, a halt
on a clear chain, a budget swap on a degraded read, a lost inclusion, or a
double-include recorded.

## Un-includable submissions

`inbox::submit` accepts any non-empty bytes, and Reth only puts signed
transactions it can decode into blocks. Bytes that decode to nothing can never
be included, so their deadline expires and the chain halts. The halt is
intended: it is the honest outcome for an entry the chain refuses to carry, and
letting the sequencer quietly drop such entries would hand it the censorship
power forced inclusion exists to remove. The cost is a griefing lever: one
cheap Sui transaction can stop the L2 until an operator intervenes. With a
carrier key configured (see
[Carrying un-includable submissions](#carrying-un-includable-submissions))
the lever closes; without one, the sequencer contains the situation instead
of rescuing it:

- One refused nonce must not starve the nonces behind it. The poller classifies
  each failure as a pool rejection (the node answered with a JSON-RPC error) or
  a transport failure (the call never completed) and moves on to the next
  pending nonce either way. `podseq_inbox_submit_failures_total` counts both.
- The same failure would otherwise repeat every poll interval, so the first
  failure per nonce warns; the identical message stays quiet on later passes
  and warns again when it changes. The state is in-memory, so a restart warns
  from scratch.
- The receipt guard still runs first: a mined nonce syncs its inclusion marker
  and never re-enters the pool.

Two rejected alternatives are worth naming. An operator-gated `abandon` call on
Sui would let the party forced inclusion is supposed to constrain delete
entries. A sequencer-local tombstone changes nothing, because the deadline is
enforced by the settlement contract and the full-node monitors, not by the
poller.

## Carrying un-includable submissions

The include-to-revert path closes the lever: a `Carrier` contract is a genesis
predeploy at `0x4200000000000000000000000000000000000012` whose `carry(nonce,
bytes)` emits a `Carried` event recording the bytes verbatim. When the pool
rejects a submission's raw bytes and the operator key is configured
(`bridge.l2_carrier_key_path`), the sequencer signs a `carry` call embedding
those bytes and submits that instead. The carrier transaction is signed and
decodable, so it can always be included; the submission's bytes become
on-chain record even though they never execute. Inclusion stops implying
successful execution, which is exactly what the deadline gate needs: the gate
reads inclusion, not execution success.

The poller treats the carrier like any other pool submission:

- The carrier's transaction hash is persisted before the pool call, so a crash
  still knows which receipt to watch (the same persist-before-pool rule as the
  raw bytes).
- The receipt guard checks the raw hash first, then the carrier hash. A mined
  carrier syncs the inclusion marker and the settle cursor prunes the entry.
- A hash the node does not know (crash between persist and submit, or an
  evicted transaction) is cleared and a fresh carrier is signed; a carrier
  still in flight is never re-signed. `podseq_inbox_carriers_total` counts
  accepted carriers.
- A carrier the pool refuses too (an unfunded operator key, for example) is a
  counted failure. The entry stays pending and its deadline halts the chain.
  That remains the honest outcome: if the chain refuses even to record a
  submission, the halt is the enforcement of last resort.

`carry` is permissionless by design. What makes a `Carried` record
attributable is not the contract's auth but the transaction sender: verifiers
read the receipt's `from`, which is the operator key. An auth gate would add
an initialize ceremony without strengthening anything. The carrier shares the
operator key's account-nonce sequence with the bridge relayer, so a carrier
and a concurrent mint race one nonce and the loser retries next pass.

The full-stack e2e runs this end to end: it submits `0xdeadbeef` through the
inbox and requires both the settle cursor advance and a `Carried` log holding
the exact bytes.

### Fuzzing the inclusion seam

`carrier_inclusion` (in `fuzz/`, libFuzzer + ASan) drives the poller's whole
inclusion decision — the raw receipt guard, the carrier guard, both pool
submits, the signing, and the marker store — through the `SubmissionSink`
seam, against an independent model of the documented ladder, over scripted L2
responses where every operation can fail independently. Three passes per input
run over one persistent store, so a carrier the pool refuses in one pass (hash
kept) meets a `Lost` verdict in the next and must re-sign exactly once, and an
in-flight carrier waits instead of re-signing. The oracle replays the ladder
with its own loop and compares the call sequence, the store state, the abort
behavior, and the failure/carrier counters per pass. A differential failure
means the implementation or this page drifted: a persist after a pool call, a
resign on an in-flight carrier, a carry on a transport failure (the call may
still be in flight), a lost entry marked included, or a ledger error that
failed to abort the pass.

## Full node verification

A full node verifies the halt from chain data alone: read `Inbox` (cursor,
oldest pending deadline), read `Registry` for the settled height, and compare
the deadline against the node's own clock with a margin. An expired oldest
deadline combined with settlement not advancing means the chain is halted:
either the sequencer stopped settling, or its `settle` calls are reverting with
`E_DEADLINE_EXCEEDED`. Both are observable without trusting any sequencer
endpoint. If settlement keeps advancing while a pending entry's deadline is
long past, the block timestamps committed in the Walrus blobs disagree with the
values passed to `settle`, which is an attributable equivocation.

### Fuzzing the read protocol

`deadline_confirmation` (in `fuzz/`, libFuzzer + ASan) drives the monitor's
whole read protocol — snapshot reads, the oldest-entry read, and confirmation
reads — against an independent model of the documented loop, over scripted
chain states that change between every transport call. The seed corpus pins the
outcomes that matter: a confirmed halt, a halt standing across a submit-only
race (a submit moves `next_nonce`, which a confirmation must ignore), a settle
landing between reads ending `Active`, three invalidating confirms ending
`InconsistentSnapshot` — never a false halt — and a past-deadline witness
confirmed as `Violated`. A differential failure means the implementation or
this page drifted: wrong fields compared, a confirm on a non-halted verdict, a
wrong attempt bound, or an unconfirmed halt asserted.

## Open work

- None left in the composition itself: the exit queue now works end to
  end against a halted settlement. The inbox-derived halt verdict
  unlocks forced exits, balance proofs verify against settled state
  roots anchored on Sui, and payouts serve the queue in `(height, seq)`
  order — see [exit queue](./exit-queue.md). Ongoing work is tracked in
  the [roadmap](./roadmap.md).
