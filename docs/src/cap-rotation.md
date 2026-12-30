# Cap rotation

The sequencer's authority over settlement and the bridge lives in two owned Sui
objects: `SettlerCap` (settle calls, `move/sources/settlement.move`) and `BridgeCap`
(release calls, `move/sources/bridge.move`). Both are transferred to the operator at
initialization, and both say "transferable for sequencer rotation" — but no rotation
mechanism exists. A raw `sui::transfer::transfer` is the only primitive available, and
it is exactly wrong: it is immediate, it cannot be taken back, and it invalidates every
settle or withdraw transaction the old wallet still has in flight.

This document records the research behind the rotation design, the alternatives, and the
chosen mechanism: the caps are entombed inside the shared objects they guard, authority
becomes module state checked against the transaction sender, and rotation is a
two-step, timelocked state transition with a grace window for the previous owner. The
node swaps its signing wallet at the confirmed transition without stopping block
production or the relayer, and derives its role from chain state after a crash.

## Background: how other systems handle this

### EVM rollups: ownership is a storage slot

On Ethereum, operator authority is contract state. `Ownable` keeps an `owner` address
slot and `onlyOwner` compares it against `msg.sender` at every call;
[`Ownable2Step`](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/master/contracts/access/Ownable2Step.sol)
adds the two-step handshake — the current owner sets `_pendingOwner`, and **the new
owner** completes with `acceptOwnership()`, so a typo or a lost key can never strand the
contract ([OpenZeppelin access control
docs](https://docs.openzeppelin.com/contracts/5.x/access-control)). Because ownership is
a plain slot, a stack of standard patterns composes on top: governance timelocks delay
and stage every privileged action, and upgrade proxies carry their own admin chains.

OP Stack chains stack these: the [fault proof
rollout](https://optimism.io/blog/the-fault-proof-system-is-available-for-the-op-stack)
moved withdrawal liveness off the privileged proposer and under a Security Council
backstop, and [protocol upgrade
#7](https://gov.optimism.io/t/final-protocol-upgrade-7-fault-proofs/8161/1) restructured
exactly these ownership edges for Stage 1 — the L1 ProxyAdmin became a 2-of-2, and the
`setResourceConfig` setter was removed so the System Config Owner could no longer
misconfigure the [forced-inclusion
path](https://docs.optimism.io/op-stack/fault-proofs/explainer) by shrinking its gas
budget. That forced-inclusion path itself — users submitting to the `OptimismPortal` on
L1, included by the sequencer within roughly half a day — is the user-facing escape
hatch. Arbitrum's variant is the Delayed Inbox: after `delayBlocks` (7200 ≈ 24 h,
bounded by a adaptive `delayBuffer`) anyone can call
[`forceInclusion`](https://docs.arbitrum.io/how-arbitrum-works/deep-dives/forced-transactions)
to promote a held message into the sequencer inbox, with a [Censorship
Timeout](https://docs.arbitrum.io/how-arbitrum-works/deep-dives/sequencer) shortening
the wait under sequencer outage
([Nitro whitepaper](https://docs.arbitrum.io/nitro-whitepaper.pdf)). At the protocol
layer, [EIP-7547 inclusion
lists](https://eips.ethereum.org/EIPS/eip-7547) attempted consensus-level forced
inclusion and stalled in draft; [EIP-4844](https://ethereum.org/roadmap/danksharding/)
is the data-availability half (blobs, ~18-day retention) — the role Walrus plays here.

The relevant observation is not the escape hatches (Podseq's counterpart is the
force-inclusion inbox from the settlement design) but what the EVM makes easy: rotating
the operator key is writing a new value into a slot, the new owner can always complete
the handshake, and an in-flight transaction that loses the race simply reverts on the
`msg.sender` check — graceful, visible, harmless.

### Sui: ownership is the protocol

Sui has no such slot. `SettlerCap` and `BridgeCap` are
[address-owned objects](https://docs.sui.io/develop/objects/object-ownership/address-owned):
"an address-owned object is only accessible to its owner … other addresses cannot
access owned objects in any way." The [`sui::transfer`
module](https://docs.sui.io/references/framework/sui-framework/transfer) is the only way
to change that, and it is unconditional — there is no pending-owner handshake to copy.
[Sponsored transactions](https://docs.sui.io/develop/transaction-payment/sponsor-txn)
change who pays gas, not who owns inputs, so they do not help a new owner claim a
capability it does not hold.

Existing Sui systems pick one of two poles, and neither rotates hot:

- **Single static cap.** The common vault/escrow shape — the one Podseq's contracts
  currently use — mints an admin cap, transfers it once, and never moves it again.
  Rotation is either absent or a raw transfer with every failure mode listed above.
- **Validator committee.** [Sui
  Bridge](https://github.com/MystenLabs/sui/issues/14983) escrows assets behind the
  active validator set ([`bridge::committee`
  module](https://docs.sui.io/references/framework/sui_bridge/committee)): ⅓-stake
  signature thresholds authenticate transfers, and membership "is refreshed every epoch
  along with Sui epoch change" — validators rotate keys, but rotation lands only at
  epoch boundaries, never mid-stream.

Between "static cap" and "epoch-frozen committee" there is no hot-swap pattern to copy.
That gap is the problem this design fills.

## Two protocol facts shape the design

**1. Input authorization is checked against the sender at execution time.**
A transaction may pass an owned object as input only if the sender owns that object when
the transaction executes. Two consequences:

- A `next_owner` field *on the cap* is unclaimable. The new owner cannot call
  `claim(&mut cap)` — they cannot pass `cap` as input at all. The EVM handshake maps to
  Sui only if ownership stops being an object property.
- A `transfer` invalidates in-flight work. Any settle/withdraw transaction the old
  wallet signed but has not yet landed fails its input checks once the transfer
  executes, because the same object is now owned by someone else. Gas is spent, no
  effect lands, and if the transfer was the *goal*, the failure window is unavoidable
  rather than exceptional.

**2. Package upgrades freeze shapes, not bodies.** The
[upgrade compatibility rules](https://docs.sui.io/develop/publish-upgrade-packages/upgrade)
require existing struct layouts (and abilities) to stay identical, allow new structs and
functions, allow changing function implementations, and allow changing non-`public`
signatures. `settle` and `withdraw` are `public`, so their signatures — including the
capability parameters — are frozen forever. New state must therefore live in
[dynamic fields](https://docs.sui.io/develop/objects/dynamic-fields) on the shared
objects, and new behavior must be new functions, with the old ones retired by making
their required inputs impossible to provide.

## Alternatives

### A. Two-step handover of the cap object (the baseline, refined)

The plan's baseline — `next_owner` on the cap, admin pre-authorization, timelocked
claim — has to be reshaped to survive fact 1: the pending state moves onto the shared
`Registry`/`Vault`, and the *claim* becomes a gated `transfer` that the **old** owner
still signs, because only the old owner can pass the cap as input:

1. `request_rotation` (old owner): writes `pending = (to, eligible_at)`.
2. After the timelock, `handover(cap, registry)` (old owner): checks the pending state,
   then `transfer::transfer(cap, to)`.
3. The node watches for the transfer and swaps wallets.

- *Timelock*: a module constant (24 h). *Cancel*: old owner only. *Wallet switch*:
  quiesce — stop issuing, drain in-flight, transfer, resume on the new key. *In-flight*:
  anything signed before the transfer and landing after it **fails**; the quiesce window
  only shrinks the race, never closes it, because the node can crash mid-window.

Rejected. The new owner cannot complete the rotation (fact 1), so a lost or corrupted
old key between steps 1 and 2 freezes rotation mid-way. There is a hard interval —
transfer confirmed, wallet switch pending — where no key can settle, and a crash in it
is only survivable because force-inclusion deadlines turn the outage into a visible
halt rather than silent damage. "Never invalidate in-flight transactions" cannot be
met, only apologized for.

(A Sui-specific patch — transferring the cap to a
[`sui::party`](https://docs.sui.io/references/framework/sui-framework/transfer) so old
and new owners can both use it during the window — was considered and dropped: party
objects always take the consensus path, putting that penalty on every settle call in
the block-production critical path, for a mechanism that still ends in a raw
transfer.)

### B. Entombed capability, authority in shared-object state — chosen

The capability stops being the gate. Each cap is moved into a dynamic field of the very
shared object it guards (the *entombment*), which simultaneously kills the
object-ownership gate (nobody can pass the entombed object as input any more) and
preserves the object as an inert artifact. Authority becomes a dynamic-field record
checked against `tx_context::sender`, and rotation becomes a two-step state transition
on that record — the `Ownable2Step` handshake, rebuilt out of Sui primitives the EVM
does not have: dynamic fields for state, the Sui `Clock` for the timelock, and a
previous-owner grace window instead of a mempool to absorb in-flight work.

- *Timelock*: chosen at request time within module bounds (default 24 h). *Cancel*: the
  current authority may cancel or replace a pending request; the pending request also
  expires on its own if never claimed. *Wallet switch*: claim, then swap while both
  keys are accepted (grace window), then retire the old key. *In-flight*: never
  invalidated — old-signed transactions stay authorized through the grace window.

Why chosen: it is the only alternative where the **new** owner completes the rotation,
so the mechanism is safe against a lost old key; there is never an interval with zero
valid authorities; and in-flight invalidation is impossible by construction rather than
by careful timing.

### C. Committee or multisig custody

Make the authority a [native k-of-n multisig
address](https://docs.sui.io/guides/developer/cryptography/multisig) (weights +
threshold, ≤ 10 parties), or a Move-managed committee in the image of Sui Bridge.
Rotation becomes a membership change. Rejected for this stage: Podseq has exactly one
operator, so a threshold adds quorum-stall failure modes — the availability risk K4 is
trying not to worsen — while the in-flight problem during a membership change is the
same as Alternative A's. This is the natural end state when the operator set
decentralizes, and the chosen design's authority field makes it an address-level swap
away; nothing here blocks it.

### What varies across the alternatives

|                            | A. cap handover           | B. authority-in-state (chosen)     | C. committee / multisig         |
| -------------------------- | ------------------------- | ---------------------------------- | ------------------------------- |
| Who completes rotation     | old owner (forced)        | **new owner**                      | threshold of members            |
| Survives old-key loss      | no — stuck pending        | **yes**                            | yes, if quorum lives            |
| Interval with no authority | yes (transfer → switch)   | **never**                          | possible (quorum stall)         |
| In-flight old-signed txs   | invalidated by the race   | **valid through grace window**     | invalidated by membership change|
| Hot path cost              | unchanged                 | one dynamic-field read + compare   | unchanged or worse              |
| Migration                  | state fields only         | entombment (one transaction)       | re-key ceremony                 |
| Fits single-operator stage | partly                    | **yes**                            | no                              |

## Chosen design

### On-chain state

One `RotationState` per guarded object, stored as a dynamic field on `Registry.id` and
on `Vault.id` (keys are unit marker types, so no layout change is needed and the states
cannot collide with other dynamic fields):

```move
public struct RotationState has store {
    /// The address whose settle/withdraw calls are authorized right now.
    authority: address,
    /// Previous authority, still authorized until `prev_until_ms` (grace window).
    prev: Option<(address, u64)>,
    /// Pre-authorized next authority and the earliest claim time.
    pending: Option<PendingRotation>,
}

public struct PendingRotation has store {
    to: address,
    eligible_at_ms: u64,
}
```

Independent state per object, but the node always drives both through a single
programmable transaction block, so the two rotations cannot drift apart.

### New entrypoints

| Function (on `settlement` / `bridge`)  | Caller          | Checks                                                        |
| -------------------------------------- | --------------- | ------------------------------------------------------------- |
| `entomb_settler_cap_ops(cap, registry, ctx)` / `entomb_bridge_cap_ops(cap, vault, ctx)` | current cap owner | input ownership (last object-auth check ever); stores cap in a dynamic field, initializes `authority = sender`, mints the object's `OpsCap` to the sender |
| `settle_as(registry, inbox, clock, …)` / `withdraw_as<T>(vault, clock, …)`      | authority (or prev, in grace) | `sender == authority`, else `prev` and `now <= prev_until_ms`; then the existing gate logic |
| `request_rotation_ops(registry, clock, to, delay_ms, ops)` / same on `vault`    | `OpsCap` holder | the cap is bound to this object (`E_OPS_MISMATCH` otherwise); `MIN_DELAY_MS <= delay_ms <= MAX_DELAY_MS`; overwrites any pending; the sender is never read |
| `cancel_rotation(…)`                   | authority       | clears `pending`                                              |
| `claim_rotation(…)`                    | **pending target** | `sender == pending.to` and `eligible_at_ms <= now <= eligible_at_ms + CLAIM_WINDOW_MS` |
| `retire_previous(…)`                   | authority       | clears `prev` (one-way, after the swap is verified)           |
| `mint_ops_cap(parent, recipient, ctx)` / `retire_ops_cap(ops)`                  | authority / holder | one-shot legacy mint straight to the cold address; one-way destroy (see ops custody) |
| `entomb_upgrade_cap(cap, registry, ops)`                                        | `OpsCap` holder | cap bound to this object; rotation state live; slot empty (`E_UPGRADE_CAP_PRESENT`) — moves the package's `UpgradeCap` under steering custody (see upgrade custody) |
| `authorize_package_upgrade(registry, ops, policy, digest)`                      | `OpsCap` holder | cap bound to this object; slot present (`E_NO_UPGRADE_CAP`) — issues the framework upgrade ticket; the ticket/receipt hot potatoes make the upgrade one atomic PTB |
| `commit_package_upgrade(registry, ops, receipt)`                                | `OpsCap` holder | consumes the upgrade receipt, finalizing the upgrade on the entombed cap |
| `set_active_pointer(registry, ops, id)`                                          | `OpsCap` holder | advances the chain-published active-package pointer: a Registry dynamic field keyed by a raw `vector<u8>` (`PackageActivated` event). The stdlib key type has no defining package, so readers derive a stable field id across upgrades (see upgrade continuity) |
| `commit_and_activate_pointer(registry, ops, receipt)`                            | `OpsCap` holder | consumes the receipt AND advances the raw pointer in the same block — the single-PTB ceremony once the deployed build carries it (v3 on) |
| `activate_package(registry, ops, id)` / `commit_and_activate_package_upgrade(…)` | `OpsCap` holder | the typed-key twins of the rows above; kept deployed for compatibility but dead weight — a typed dynamic-field key re-addresses with the defining package, so a pointer written by an upgraded module is invisible to origin-key readers (found live 2026-12-17) |
| `restrict_package_upgrades(registry, ops, policy)`                              | `OpsCap` holder | only the framework `additive`/`dep_only` tiers (`E_TOO_PERMISSIVE` otherwise); the framework rejects any loosening |
| `request_window_change(registry, inbox, clock, new_window_ms, delay_ms, ops)`  | `OpsCap` holder | cap bound to this object; window within `[1 min, 1 h]`; a widening waits out `delay_ms` (10 min–7 d) before it applies, a narrowing lands in the same transaction (see force inclusion) |
| `cancel_window_change(registry, inbox, ops)`                                    | `OpsCap` holder | drops a staged widening before its timelock elapses |
| `freeze_package(registry, ops)`                                                 | `OpsCap` holder | removes and destroys the entombed cap (`package::make_immutable`) — the package becomes permanently immutable |

The pre-ops entrypoints `entomb_settler_cap`, `entomb_bridge_cap`, and
`request_rotation` keep their published signatures but their bodies are
tombstones: every call aborts with `rotation::E_OPS_REQUIRED`. Steering
without the cap is unreachable, for the authority included.

`claim_rotation` flips `authority` to the caller and sets
`prev = (old, now + PREV_GRACE_MS)` in the same transaction — the atomic cut-over. All
five transitions emit events (`RotationRequested`, `RotationCancelled`, `RotationClaimed`,
`PreviousRetired`, `CapEntombed`) so full nodes and indexers observe rotation from chain
data alone.

The frozen public entrypoints `settle`/`withdraw` keep their signatures; after
entombment they are unreachable (their capability input is owned by the shared object),
and their bodies are repointed to abort with `E_ROTATED` as defense in depth.

### Parameters

| Constant         | Value    | Rationale                                                                                              |
| ---------------- | -------- | ------------------------------------------------------------------------------------------------------ |
| `MIN_DELAY_MS`   | 10 min   | still catches a mis-typed target before anything irreversible; matches ops reaction time               |
| `MAX_DELAY_MS`   | 7 days   | upper bound for governance-style staging; Arbitrum's 24 h forced-inclusion delay is the reference point |
| default delay    | 24 h     | one full observation window at the default                                                             |
| `CLAIM_WINDOW_MS`| 7 days after `eligible_at_ms` | a stale pre-authorization expires instead of waiting forever for a claim           |
| `PREV_GRACE_MS`  | 10 min   | must exceed the worst in-flight lifetime: `COMMIT_TX_WAIT` (30 s) times the retry bound, with margin    |

During the grace window both addresses can settle and withdraw. `retire_previous` is
the node's deliberate "I am done with the old key" signal; `PREV_GRACE_MS` is only the
backstop if the node dies right after claiming.

## Atomicity argument

The rotation must (a) never invalidate in-flight transactions, (b) never race the old
owner, (c) never break settlement — and it must survive a node crash at any point.

**(a) In-flight transactions.** A settle or withdraw transaction signed by the old
wallet remains authorized as long as it executes before `prev_until_ms`. The node only
retires the previous authority after its in-flight set is empty, and `PREV_GRACE_MS`
(10 min) dwarfs the longest signing-to-finality lifetime in the system (30 s commit
wait, bounded retries). Even the pathological case — the node claims, then crashes
before swapping wallets — leaves both keys valid for ten minutes, which is recovery
time, not a race. The failure mode this eliminates is Alternative A's: there is no
single transaction after which previously-valid signatures stop working.

**(b) No race with the old owner.** After `claim_rotation` there is exactly one
authority, and only it can cancel a pending rotation. Steering — requesting or
replacing a rotation — belongs to the `OpsCap` holder, not to whichever key is
the authority (see ops custody below). The old owner cannot redirect a rotation
to itself, cannot accelerate the timelock (the Sui `Clock` anchors
`eligible_at_ms` at request time, and claims before it abort), and cannot revive
an expired claim. The one dangerous power the authority key keeps is
cancellation — which is the safe direction: a compromised authority key can at
worst stall rotation, visibly and on-chain, until the operator re-requests with
the cap. It cannot steer the rotation anywhere, which is the escalation
`Ownable2Step` still allows and this design does not.

**(c) Settlement continuity.** Entombment initializes `authority = sender`, so from the
first rotation-state transaction onward there is no moment without a valid authority:
claim overlaps old and new by construction, an unclaimed pending request leaves the old
authority fully in charge, and an expired one is a no-op. The force-inclusion machinery
is untouched throughout: `settle_as` runs the same `inbox::enforce_settle` gate, so a
crash mid-rotation degrades to exactly the K2/K3 semantics — a visible settlement stall
that full nodes can already verify from chain state, now with the rotation state also
readable on chain to attribute *why* settlement stalled.

**Crash safety is derivation, not bookkeeping.** The node holds no local rotation
phase; on every boot it reads `RotationState` (for both objects) plus the `Clock` and
selects its role — mirroring the deadline monitor's read-from-chain-state design:

| Observed state                                  | Derived role                                                        |
| ----------------------------------------------- | -------------------------------------------------------------------- |
| `authority == old`, no pending                  | settle on the old key (pre-rotation normal)                          |
| `authority == old`, `pending.to == new`         | settle on the old key; at `eligible_at_ms` sign `claim_rotation` with the new key; swap on confirmation |
| `authority == new`, `prev` valid, now < `prev_until_ms` | settle on the new key; drain, then `retire_previous`         |
| `authority == new`, no `prev`                   | settled — rotation complete                                          |
| `authority` is neither key                      | misconfiguration: refuse to settle (fail closed, loudly)             |

Every step is an idempotent on-chain transition, so a crash at any point replays to the
same result.

## Node runtime

**Signer state today.** `crates/sui/src/settlement.rs` loads one `suiprivkey` file at
startup (`load_signer`) and derives the address; `crates/sui/src/lib.rs` holds the
signer as `Arc<Mutex<Settlement>>` with a lock-free address snapshot alongside; the
relayer (`crates/node/src/bridge.rs`) loads the `BridgeCap`-owning key path the same
way; `crates/node/src/keyring.rs` generates new keys.

**The change, in shape.** A rotation watcher task polls both `RotationState` records
over the same mockable `get_object` transport the inbox tracker and deadline monitor
use, runs the derived-role table above, and performs the wallet swap as an in-place
replacement of the signing key and address inside the shared signer — block production
and the relayer take the same lock on their next call and simply continue on the new
key. The address snapshot becomes shared, atomically swappable state (`RwLock` or an
arc-swap), since several client clones read it lock-free today. The relayer's EVM key
is out of scope: it is not a capability holder on Sui.

**Key ceremony.** `keyring generate` mints the new key to a staged path and the address
is topped up with SUI for gas; `request_rotation` runs in one PTB for both objects; at
`eligible_at_ms` the watcher signs the claim with the staged key; after the claim and a
drain check, `retire_previous` runs and the staged key file becomes the active
configuration. The old key file is archived and destroyed.

## Migration

1. Upgrade package: new module state and entrypoints land; nothing behavioral changes
   yet — `settle`/`withdraw` still work exactly as before.
2. One PTB, signed by the current cap owner: `entomb_settler_cap` +
   `entomb_bridge_cap`. Both caps move into their shared objects, `authority` is
   initialized to the same address that owned the caps, and the old entrypoints become
   unreachable (their input can no longer be legally provided by any sender). No gap,
   no behavior change from the outside.
3. From here the rotation machinery is live and the sequencer calls `settle_as` /
   `withdraw_as`.

Step 2 is deliberately a rotation of zero addresses: it proves the whole mechanism
(including a later claim against it) while changing nothing an attacker could exploit.

The node that performs the upgrade is also the cap owner and the settlement signer,
so it now runs step 2 itself. When a poll finds a shared object with no rotation
state and the matching cap id is configured (`sui.settler_cap_id`, `bridge.cap_id`),
it submits that object's entombment PTB signed with the current settlement key and
settles normally on the next poll. Without a configured cap id it fails closed with
a loud error, and an unreadable chain state never entombs (the ceremony moves an
owned object; a stale read must not move someone else's cap). Deployments whose
caps live in some other wallet still run step 2 by hand.

## Ops custody (steering is separate from settling)

Entombment mints an `OpsCap` per guarded object — bound to that object's id
forever — and transfers it to whoever signed the ceremony. Holding an object's
`OpsCap`, not being its rotation authority, is what authorizes
`request_rotation_ops`; the sender of the request is never read. That split is
the point: the hot sequencer key settles and withdraws, and cannot stage a
rotation to a key it controls, because it does not hold the cap.

- **Custody.** After the ceremony, move both caps to a cold wallet with a plain
  transfer (`OpsCap` has `store`; `sui client transfer` works). A hot key that
  is compromised afterwards can settle — that risk is unchanged and unchangeable
  while it holds the authority — but it cannot redirect future authority.
- **One mint per object.** `entomb_ops` records a mint marker as a dynamic
  field; `mint_ops_cap` refuses once the marker exists. A key compromised after
  the ceremony cannot mint itself a second cap.
- **The legacy ceremony.** Deployments entombed before the `OpsCap` existed
  have live rotation state but no cap and no marker. `mint_ops_cap(parent,
  recipient, ctx)` — authority-signed, one-shot — mints straight to the cold
  address, so the hot key never holds steering even once.
- **Retirement.** `retire_ops_cap` destroys a cap one-way (event on chain).
  Steering for that object is gone for good; settlement is unaffected. Losing a
  cap without retiring it bricks steering the same way — settlement keeps
  running, but no further rotation can be requested for that object.
- **Wrong-object caps fail closed.** A cap bound to the Registry cannot steer
  the Vault (`E_OPS_MISMATCH`), so one leaked cap is one leaked object's
  steering, not both.
- **Cancellation stays with the authority.** A compromised authority key can
  clear a pending request, stalling rotation until the operator re-requests.
  That is a visible livelock, not an escalation: cancel grants no power to
  stage a claim.

## UpgradeCap custody and aging

Everything above guards the live gates. The `UpgradeCap` sits above all of it: an
upgrade can repoint every entrypoint, replace the authority checks, or mint itself a
fresh `OpsCap`. Whoever holds the raw cap holds the whole package, so its custody is
not one more hardening item — it is the ceiling on the rest.

The policy has three moves:

- **Entomb at deploy.** The deploy ceremony entombs the `UpgradeCap` in the Registry
  (`settlement::entomb_upgrade_cap`) right after the SettlerCap ceremony, under the
  module-private `UpgradeKey` dynamic field. From that transaction on, a raw-cap
  upgrade is impossible: the only authorization path borrows the cap from the slot,
  and that path sits behind the `OpsCap` gate. A deployment never exists in which a
  wallet can spend the backstop directly.
- **Upgrade through the gate.** `authorize_package_upgrade(registry, ops, policy,
  digest)` issues the framework's upgrade ticket only to the Registry's `OpsCap`
  holder. Ticket and receipt are hot potatoes, so an upgrade is one PTB —
  authorize → `Upgrade` command → `commit_package_upgrade` — and lands whole or not
  at all. `podseq_sui::settlement::upgrade_package` builds that block, taking module
  bytes and digest verbatim from `sui move build --dump-bytecode-as-base64`. The
  CLI's digest is the one validators recompute; this crate keeps no second
  implementation of the hash to drift.
- **Age toward immutable.** `restrict_package_upgrades` tightens the cap's policy to
  `additive` or `dep_only` (never looser), and `freeze_package` destroys the cap
  through `package::make_immutable` — one way, event on chain. The ladder ends in a
  package that can no longer be upgraded at all, for operators done iterating.

This whole path ran against live testnet on 2026-11-17 — restrict to additive, two
expected-abort probes, a real additive upgrade, and a post-upgrade settle — see
[the exercise below](#live-upgrade-exercise-testnet-2026-11-17).

Two checks the Move side cannot make, and what covers them:

- *Does the cap match this package?* Move cannot read its own package id. The deploy
  path entombs the cap minted by the same publish transaction, so the match holds by
  construction. The migration ceremony reads the cap's `package` field off the chain
  and refuses to entomb a foreign cap — the slot never opens again, so a wrong cap
  would be permanent.
- *Custody before steering?* Entombment aborts unless the Registry's rotation state
  is live. Order matters: steering infra first, then the backstop.

Deployments that predate upgrade custody migrate by upgrading the package, then
running `podseq_sui::settlement::entomb_upgrade_cap`, signed by whichever wallet
still holds the raw cap plus the Registry's `OpsCap`. Until that runs, the raw cap
still spends upgrades — the same exposure every Sui deployment has by default.

### Upgrade continuity: the chain-published active package id

Move calls do not route from the original package id to later versions, so an
upgrade moves the address every caller must resolve — previously by hand-editing
each node's config (the live upgrade exercise's first finding). The upgrade
ceremony now records the active id on chain: a Registry dynamic field holding
the current package address, which consumers read instead of config.

The field is keyed by a raw `vector<u8>` (`b"active_package_pointer"`), not by
a typed struct. Dynamic-field keys are hashed together with their key type, and
a struct's type identity includes the package that defines it — the
2026-12-17 live rehearsal found that a pointer written by the upgraded module
under `settlement::PackageKey` re-addresses with the new package and is
invisible to readers deriving the key from the origin one. A stdlib
`vector<u8>` key has no defining package, so the derived field id is stable
across upgrades: Rust readers compute it from the Registry id alone
(`podseq_sui::package_pointer::package_pointer_field_id`, the `vector<u8>`
type tag plus the BCS-encoded key). The typed twins — `activate_package`,
`commit_and_activate_package_upgrade`, `settlement::active_package` — remain
deployed for compatibility and are dead weight.

The ceremony is two transactions on the current protocol, because the `Upgrade`
command produces a single output (the receipt); a ceremony consuming a second
output (the new package id) aborts with `SecondaryIndexOutOfBounds`, which the
same rehearsal caught live. Transaction one runs
`authorize_package_upgrade → Upgrade → commit_package_upgrade` — all
origin-package functions, since calls inside an upgrade transaction resolve
against the pre-upgrade version, and one that only exists in the new build
aborts `FunctionNotFound`. Transaction two runs `set_active_pointer` with the
id from transaction one's effects; between the two, the package is committed
but not yet pointed, and followers keep the origin id for that one
transaction. Once the deployed build carries `commit_and_activate_pointer`
(v3 on), ceremonies collapse back into one PTB —
`authorize → Upgrade → commit_and_activate_pointer` — where the receipt names
the new id, so the pointer cannot name a package the block did not install.
`settlement::active_pointer` returns `none` while the package has never been
upgraded — the configured origin id is active.

Consumers follow the pointer instead of editing config:

- The sequencer's settle path re-reads it per settle attempt and repoints the
  settlement signer in place (visible across client clones, like the rotation
  key swap); the bridge relayer re-reads it per relay pass and repoints the
  bridge client the same way. A failed read keeps the current package — a Sui
  partition never pauses settling — and the next attempt re-reads.
- `sui.follow_package_pointer` (default on) disables the follower; the
  configured `sui.settlement_package_id` stays the ORIGIN id forever either
  way, and `podseq_package_pointer_changes_total` counts every repoint.
- Full nodes need no handling: they derive dynamic-field ids from object ids
  (unchanged) and never call the package's functions. The trust note: the
  pointer is `OpsCap`-gated — the same steering custody that performs the
  upgrade, which could do strictly more damage by upgrading the package itself —
  so following it adds no new trust. And the full-node verification stack
  (state-root anchors, block integrity gate) is pointer-independent: settles
  from anything but the real protocol still fail those checks.

## Residual risks and follow-ups

- **Full-node block-signature verification follows a rotation (closed).**
  The last sequencer-trusting piece of verification is gone: the block
  header carries the signer's ed25519 public key, the sequencer swaps its
  block-signing key at the watcher's adopt (`HotBlockSigner` over the shared
  adopt cell), and the full node verifies the signature against the carried
  key — which the signing message commits to — then anchors it by checking
  that the key's Sui address (`blake2b256(0x00 || pubkey)`) is in the set
  the Registry's `RotationState` authorizes (`rotation::accepted_block_signers`,
  the chain data the full node already reads). The static
  `signer.sequencer_pubkey` stays the fallback for keyless blocks
  (pre-wire blobs) and for the key it names. Anchoring from the chain state
  ALONE is not possible: the Sui address is a one-way hash of the public
  key, so an address in the rotation state cannot be turned back into a
  verifying key — the header must supply it, and the header supply is
  trustworthy precisely because the signature commits to it. The wire
  change rides the DA-wire fuzz corpus (both shapes seeded), and the
  full-stack rotation drill requires the full node to apply heights settled
  after the swap with no config repoint. Ordering rule for operators: a
  full node must run a carried-key binary before the first rotation it has
  to follow, and needs `sui.settlement_package_id` set (see the runbook's
  rotation procedure).
  One hole found in the 2026-12-30 security review, since fixed: the anchor
  reads the signer set *at the clock's now*, and `RotationState` keeps no
  history — a key whose grace expired one rotation later could never anchor
  again, so a full node joining after two rotations stalled at the first
  height of the middle era (fail-closed: nothing forged was accepted). The
  anchor is now path-scoped: settled DA heights treat it as attribution (the
  height's authorization comes from `settle` committing the blob id under
  `SettlerCap`), while unsettled p2p announces still gate on it. See the
  security review's custody surface for the full analysis.
- **Pre-claim compromise of the current key** can cancel a pending rotation but
  can no longer steer one: requesting requires the object's `OpsCap` (see ops
  custody above), which the sequencer key does not hold. The remaining power —
  repeatedly cancelling the operator's requests — is a visible denial of
  rotation, not a takeover. A lost or unretired `OpsCap` is the mirror risk:
  steering for that object is gone while settlement continues.
- **`UpgradeCap` custody** is closed — the cap is entombed under steering custody at
  deploy, and the aging ladder (restrict → freeze, see above) turns it off on the
  operator's schedule. What remains is operator discipline, not protocol: actually
  moving the `OpsCap` to cold storage and running the migration ceremony on
  pre-custody deployments.
- Fuzzing and gas measurement landed; see [Verification](#verification).

## Requirements mapping (K4)

| K4 requirement                                                     | Where it is met                                                        |
| ------------------------------------------------------------------ | ---------------------------------------------------------------------- |
| A swap must not invalidate in-flight settle/withdraw transactions  | grace window + drain-before-retire (atomicity a)                       |
| A swap must not race the old owner                                 | claim-only-by-target, clock-anchored timelock, cancel-only authority (atomicity b) |
| A swap must not break settlement                                   | never-zero-authorities invariant; claim overlaps old and new (atomicity c) |
| Node-runtime wallet switch without stopping production or relayer  | in-place signer swap under the existing lock; watcher drives it        |
| Crash mid-window resumes in the correct role                       | role derived from chain state; idempotent on-chain steps               |
| Independent verification without trusting the sequencer            | `RotationState` + events are plain shared-object state, readable like the inbox |
| The hot key cannot steer rotation                                   | steering requires the object's bound `OpsCap`; `request_rotation` is a tombstone; the mint is one-shot and marked |

## Verification

Adversarial tests, fuzzing, gas measurement, and a live steering exercise
against the implementation. The
closing question: whether a Cap swap can proceed atomically with an in-flight
settlement batch, without a race with the old owner. Answer: yes — every
interleaving of old-key and new-key calls inside the rotation window is either a
valid sequential history or a clean abort; nothing lands twice and nothing
invalid. Evidence below.

### Adversarial cases

Sui linearizes a shared object's transactions, so "concurrent" old-owner calls
mean interleaved ones; the tests pin every interleaving class. Sender-sensitive
calls bind a fresh tx context (see the Move test helper pattern).

| Case | Where pinned | Result |
| --- | --- | --- |
| The pre-authorized target acts before its claim | `rotation::the_preauthorized_target_cannot_act_without_claiming` | aborts `E_NOT_AUTHORIZED` — the staged key is nobody until the claim lands, so a half-rotated sequencer fails closed |
| The previous authority steers during its grace window | `rotation::the_previous_owner_cannot_steer_during_grace` | aborts `E_OPS_REQUIRED` — grace authorizes settle/withdraw, never steering; the tombstoned `request_rotation` rejects everyone, and the old key holds no `OpsCap` |
| The authority itself tries the tombstoned request | `rotation::the_tombstoned_request_aborts_even_for_the_authority` | aborts `E_OPS_REQUIRED` — steering is unreachable without the cap, for the authority included |
| A stranger steers with a bound cap | `rotation::the_ops_holder_can_request_without_being_the_authority` | succeeds — the cap is the whole check; only the pre-authorized target can then claim |
| A Registry cap steers the Vault | `rotation::an_ops_cap_bound_to_another_object_cannot_steer` | aborts `E_OPS_MISMATCH` — caps are bound at mint, per object |
| Steering during grace | `rotation::the_ops_holder_can_steer_during_grace` | succeeds for the cap holder; the claim still waits out its own timelock |
| A second ops mint | `rotation::the_legacy_mint_is_one_shot` | aborts `E_OPS_MINTED` — the marker makes the mint one-shot per object |
| A non-authority runs the legacy mint | `rotation::the_legacy_mint_is_authority_only` | aborts `E_NOT_AUTHORIZED` — the custody ceremony is authority-signed |
| The previous authority retires itself mid-grace | `rotation::the_previous_owner_cannot_retire_itself_during_grace` | aborts — retiring is the current authority's one-way act |
| Retire vs. the grace clock | `rotation::retiring_the_previous_kills_its_window_immediately` | the old key is rejected immediately after the one-way retire; the window is not kept open by the clock |
| Settlement interleaved with the full rotation window | `settlement::settles_interleave_with_the_claim_and_retry_across_the_swap` | old-key settles run through pre-authorization and the timelock wait, both keys settle inside grace, a duplicate submission is an idempotent no-op across the swap, heights stay sequential, no settlement failure |
| Old-key equivocation after the swap | `settlement::the_previous_owner_cannot_rewrite_a_height_after_the_swap` | aborts `E_CONFLICTING_BLOB` — grace never licenses re-signing a settled height with a different blob |
| Half-rotation (Vault rotated, Registry not) | `bridge::the_vault_gate_rotates_independently_of_the_registry_gate` | the rotated key releases on the Vault while the stale key settles the Registry: each gate checks only its own record |
| The staged key settles an unrotated Registry | `bridge::the_new_authority_cannot_settle_while_the_registry_is_unrotated` | aborts `E_NOT_AUTHORIZED` — fail-closed per object |
| A foreign `OpsCap` entombs the `UpgradeCap` | `settlement::upgrade_entombment_rejects_a_foreign_ops_cap` | aborts `E_OPS_MISMATCH` — the backstop moves only under this object's steering custody |
| Upgrade authorization without custody | `settlement::authorize_without_custody_aborts` | aborts `E_NO_UPGRADE_CAP` — no ticket without the entombed cap |
| A second upgrade entombment | `settlement::double_upgrade_entombment_aborts` | aborts `E_UPGRADE_CAP_PRESENT` — the slot is one-way; a foreign cap could never replace the real one |
| Authorization after freeze | `settlement::authorize_after_freeze_aborts` | aborts `E_NO_UPGRADE_CAP` — the destroyed cap authorizes nothing, ever |
| A second freeze | `settlement::double_freeze_aborts` | aborts `E_NO_UPGRADE_CAP` — after `make_immutable` there is nothing left to freeze |
| A foreign `OpsCap` freezes the package | `settlement::freeze_rejects_a_foreign_ops_cap` | aborts `E_OPS_MISMATCH` — the one-way act needs this object's steering custody |
| The aging ladder only tightens | `settlement::restrict_ladder_tightens_monotonically`, `settlement::restrict_cannot_loosen_the_policy`, `settlement::restrict_rejects_unknown_policy_values` | additive then dep-only accepted; a weaker tier or an unknown value aborts `E_TOO_PERMISSIVE` |
| Full upgrade ceremony with the framework helpers | `settlement::upgrade_ceremony_entombs_authorizes_and_commits` | entomb → authorize → (`test_upgrade` standing in for the `Upgrade` command) → commit; the cap's version bumps and the package id round-trips |

Node-runtime crash drills (`drill_*` in `crates/sui/src/rotation.rs`) rebuild the
watcher from chain state alone on every poll — exactly what a restarted node
sees — and drive `plan` → `apply` to convergence:

| Crash boundary | First step after restart | Converges to |
| --- | --- | --- |
| Before the claim | `claim` | `claim → adopt → retire`, both objects on the staged key, prev records cleared |
| After the claim, before the swap | `adopt` (never `retire`) | `adopt → retire`; the signers are swapped before the old window closes |
| After the swap, before the retire | `retire` | the guard's adoption marker carries; no repeated adopt |
| Single-object claim (adversarial half-state) | refuse (`Misconfigured`) | no steps execute, chain state untouched — the node never half-adopts |
| Node down through the whole grace window | `adopt` then `retire` | converges anyway; the stale prev record is cleared on the next poll |

The watcher seam regression: an adopt that lands before the relayer's setup
completes is recorded in the shared `AdoptedKey` holder, and every signer source
prefers the holder over the key file — a relayer that comes up after a swap can
no longer resurrect the previous key (`an_adopt_before_the_relayer_is_up_records_the_key_for_late_setup`,
`a_relayer_starting_after_an_adopt_signs_with_the_adopted_key`).

### Fuzzing

`cargo fuzz` (libFuzzer + ASan, nightly toolchain; targets in `fuzz/`), fixed
budget of 120 s per target:

| Target | Execs | Crashes | What it covers |
| --- | --- | --- | --- |
| `rotation_state_machine` | 5,073,343 | 0 | BCS `parse_rotation_state` never panics on arbitrary bytes; `derive_role`/`plan` agree with the role table (restated as an oracle) over adversarial timestamps (0, `u64::MAX`, ±window/±grace offsets) and arbitrary authority records |
| `settlement_deadline` | 8,218,185 | 0 | `classify` matches the documented boundary (`now > deadline + margin`, equality active), the Active/Halted/Violated split over `last_settled_ts`, and `parse_clock` never panics — the oracle computes the boundary independently, so an arithmetic regression (plain `+` overflow, `<` instead of `<=`) fails the run |

The one crash the campaign surfaced was in the harness itself (a length guard in
the rotation target read past short inputs), fixed before the recorded runs.

### Live steering exercise (testnet, 2026-11-14)

The steering ceremony executed end to end against current testnet (protocol
142): fresh deploy — publish, both cap-entombment ceremonies, the UpgradeCap
entombment, and the exit queue, all inside `Settlement::deploy` /
`initialize_with_key` — then a baseline settle, an `OpsCap`-steered
`request_rotation_ops` (both objects, one PTB), the full 10-minute timelock,
the `claim_rotation` cut-over, a `settle_as` on the new authority, and the
one-way `retire_previous`. Then a second full cycle: staged by the cold cap
holder, claimed by a fresh payer, settled and retired under the new authority.
Digests in the run's `bench_state.gas.csv`.

Two findings the live run pinned:

- **Steering stayed cold across the swap.** The first authority cannot stage
  its own successor: the request aborts in the chain's owned-object check
  (`Object <OpsCap> is owned by account address <deployer>, but given
  owner/signer address is <authority>`), because the caps never left the
  deployer wallet. The second cycle's request went through signed by the cap
  holder — the same wallet that ran deploy — and the fresh payer then claimed.
  Custody discipline works as designed, on chain, not just in tests.
- **The crash-safe re-submit is a live no-op.** Re-committing an
  already-settled height with the identical blob on the new authority charged
  computation only (net 1,000,444 vs 2,451,945 for a fresh anchor) — the
  idempotent re-submit K2 leans on, observed across a completed swap.

### Live upgrade exercise (testnet, 2026-11-17)

The UpgradeCap custody ladder executed end to end against current testnet:
fresh deploy (the full ceremony, cap entombed at publish), `restrict_package_upgrades`
to the additive tier, two expected-abort upgrade probes, a real additive
upgrade — the package gained a throwaway `upgrade_probe()` function, session-local
to the run — and a post-upgrade settle plus probe call
(`crates/sui/examples/upgrade_exercise.rs`; digests in the run's
`upgrade_exercise_state.gas.csv`). Package `0x7453…665c` → `0xfbc4…0d4c` in one
PTB, `authorize → Upgrade → commit`, steered by the Registry's `OpsCap` against
the entombed cap. (The config-repoint finding this run pinned is since closed:
the ceremony records the active id on the Registry and nodes follow it — see
upgrade continuity above.)

Three findings the live run pinned:

- **Calls do not route from the original package id to the latest version.**
  After the upgrade, `sui client call` against the original id could not resolve
  the added function, while the same call against the new id succeeded
  (transaction `Eee655DC…KTPB`). So an upgrade moves the address callers must
  use: a node's `sui.package_id` config and every tool's package id have to
  repoint at the latest id after an upgrade, or they keep talking to the old
  version's function set. (Objects are unaffected — their types stay linked to
  the origin id.) This was assumed cheaply true before; it is now checked, and
  it fails.
- **Aborted transactions still advance their input objects' versions.** Each
  expected-abort probe invalidated the pinned `OpsCap` version for the next
  PTB (`object … version 0x8 … is unavailable for consumption, current version:
  0x9`, immediately after an abort that cannot have moved the object). A run
  that pins owned objects must re-fetch the pin between transactions, not
  between successful ones.
- **The ladder holds at every rung, on chain.** A looser `restrict` aborts
  `E_TOO_PERMISSIVE` (abort code 9, in `settlement::restrict_package_upgrades`);
  an upgrade requesting a policy looser than the cap's aborts `ETooPermissive`
  (code 1, in `0x2::package::authorize_upgrade`); a right policy with a wrong
  digest aborts `PackageUpgradeError::DigestDoesNotMatch` at the `Upgrade`
  command. And after the upgrade, `settle_as` on the new package id cost
  exactly the pre-upgrade baseline (net 2,451,945 MIST, the same number as the
  steering exercise's table below) — an additive upgrade leaves the settlement
  path untouched.

Gas for the ladder (MIST; net = computation + storage − rebate):

| Transaction | Computation | Storage | Rebate | Net |
| --- | --- | --- | --- | --- |
| `restrict_package_upgrades` (additive) | 1,000,000 | 3,237,600 | 3,237,276 | **1,000,324** |
| looser-policy restrict (aborts) | 1,000,000 | 3,237,600 | 3,237,276 | **1,000,324** |
| upgrade, policy looser than cap's (aborts) | 1,530,000 | 3,237,600 | 3,237,276 | **1,530,324** |
| upgrade, wrong digest (aborts) | 1,530,000 | 3,237,600 | 3,237,276 | **1,530,324** |
| `upgrade_package` (additive, the real one) | 1,530,000 | 170,802,400 | 5,957,804 | **166,374,596** |
| probe call on the upgraded package | 1,000,000 | 0 | 0 | **1,000,000** |
| missing-function call (aborts) | 1,000,000 | 0 | 0 | **1,000,000** |
| `settle_as` on the upgraded package | 1,000,000 | 4,902,000 | 3,450,055 | **2,451,945** |

The upgrade itself is storage-dominated: it pays for a second full copy of the
package's bytecode. The aborted attempts charge computation only — trying a
gate and being wrong costs about a million MIST, which is what makes the
ladder cheap to probe.

### Live upgrade rehearsal (testnet, 2026-12-17)

The full modern ceremony executed end to end against current testnet: fresh
deploy + entombment, `restrict_package_upgrades` (additive), both expected-abort
probes, a real additive upgrade, and the chain-published pointer advanced and
read back by the node's reader. Three protocol-era findings the run pinned —
each would have broken mainnet upgrades:

- **The `Upgrade` command produces a single output now.** The ceremony as
  written consumed `NestedResult(1,1)` (the new package id) and aborted
  `SecondaryIndexOutOfBounds` on-chain — in simulation AND in execution; it
  was not a dry-run artifact. The ceremony is a two-transaction bootstrap
  flow (authorize → Upgrade → `commit_package_upgrade` in tx 1, calling only
  origin-package functions; `set_active_pointer` with the id from tx 1's
  effects in tx 2). `commit_and_activate_pointer` (v3+) restores the
  single-transaction pointer advance for all future upgrades — callable in
  the tx that installs it, because by then it exists in the pre-upgrade
  version.
- **Typed dynamic-field keys re-address with the defining package.** The
  pointer written by the upgraded module's `activate_package` landed under
  `{new}::settlement::PackageKey` while every reader derived
  `{origin}::settlement::PackageKey` — invisible to all followers. The
  pointer now uses a raw stdlib `vector<u8>` key (`set_active_pointer` /
  `active_pointer`, constant `active_package_pointer`), stable across
  upgrades; the Rust reader mirrors it.
- **The gas floor jumped to ~1.071B MIST minimum per transaction** (was
  ~1M MIST computation in 2026-11): aborted upgrade probes now cost ~1.07
  SUI each, the old 50M budgets fail RPC validation, and the accumulator-gas
  reservation is checked against the ADDRESS balance, not a coin. Budget
  constants (`UPGRADE_BUDGET_MIST` 1.3B, `ACTIVATE_BUDGET_MIST` 1.1B) encode
  the measured numbers.

Also fixed en route: the drill's compose `--profile` flag position (unknown
flag on CI), stale local build artifacts producing
`VM_VERIFICATION_OR_DESERIALIZATION_ERROR` on publish (rebuild before
deploy), and the Clock input in the post-upgrade settle probe pinned mutable
when `settle_as` takes it immutably.

Gas ladder deltas vs the 2026-11-17 table: `restrict` 1.000596 (was
1.000324), abort probes 1.0717 (was ~1.0007-1.53), the real upgrade 1.2568
net (was 1.6637 — storage pricing shifted; still storage-dominated),
post-upgrade `settle_as` 1.0000 (unchanged floor).

### Gas (Sui testnet, live execution)

Measured by executing the node's real PTBs against testnet
(`crates/sui/examples/rotation_gas_bench.rs`; digests in
`bench_state.gas.csv` next to the run state). MIST, 1 SUI = 10⁹ MIST;
net = computation + storage − rebate. Cycle 1 steers and claims from the
deploy ceremony's keys; cycle 2 is steered by the cold cap holder and claimed
by a fresh payer. The deploy-internal entombment ceremonies are not in the
table (they run inside `deploy()`); the October migration measurement of the
same PTB shape — ≈4.47 M MIST each — remains the reference for the manual
ceremony.

| Transaction | Computation | Storage | Rebate | Net |
| --- | --- | --- | --- | --- |
| `settle_as` (baseline, one block anchor) | 1,000,000 | 4,902,000 | 3,450,055 | **2,451,945** |
| `request_rotation_ops` (both objects, one PTB) | 1,000,000 | 12,547,600 | 11,938,406 | **1,609,194** |
| `claim_rotation` (both objects, one PTB) | 1,000,000 | 9,462,000 | 9,461,054 | **1,000,946** |
| `retire_previous` (both objects, one PTB) | 1,000,000 | 8,854,000 | 9,461,054 | **392,946** |
| `settle_as` on the new authority (post-swap) | 1,000,000 | 4,902,000 | 3,450,055 | **2,451,945** |
| cycle 2: `request_rotation_ops` | 1,000,000 | 12,547,600 | 11,938,406 | **1,609,194** |
| cycle 2: `claim_rotation` (fresh payer) | 1,000,000 | 10,450,000 | 11,436,856 | **13,144** |
| cycle 2: idempotent re-commit of a settled height | 1,000,000 | 4,438,400 | 4,437,956 | **1,000,444** |
| cycle 2: `retire_previous` | 1,000,000 | 9,842,000 | 10,448,955 | **393,045** |

Reading the table:

- Computation is flat at the 1 M MIST floor for every call — the Move logic
  (deadline check, authority check, state transition) is noise next to
  storage.
- Storage is deposited for the records a transaction creates and refunded
  when a later transaction removes them: the claim *deletes* pending records,
  so its rebate tracks what it removes. The second cycle's claim also deletes
  the previous authority's record left by cycle 1 — one more record deleted
  than written — and nets 13,144 MIST, a near-total refund; the first cycle
  had no previous-authority record to delete yet and keeps ≈1 M net.
- Settlement is reproducible to the MIST: the baseline and post-swap
  `settle_as` rows are byte-identical across payers and heights, and the
  request row is byte-identical across the two cycles. These are stable
  references, not samples.
- A full rotation (request + claim + retire) nets ≈ 3.0 M MIST, about the
  price of a single block-anchor settle.
- The plan's first risk — whether Move + Sui gas economics can express
  deadline/halt/rotation efficiently — resolves to yes: deadline and authority
  checks add nothing measurable to computation, rotation state lives in
  existing shared objects (no new object churn), and the timelock bookkeeping
  pays for itself by being deleted at the claim.
