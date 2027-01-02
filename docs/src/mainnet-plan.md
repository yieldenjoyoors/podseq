# Podseq mainnet plan

Holding document: the path from the current testnet posture to a production
mainnet launch. Every scheduled session reads this file and must advance at
least one open item (or a named dependency of one) per run; stalled items are
flagged in review. Dates are commitments, not estimates — slipping requires a
written note in this file.

| Phase | Window | Exit criterion |
|---|---|---|
| 0 — Testnet stabilization | 2026-12-14 → 2026-12-31 | 5 consecutive green scheduled e2e-full runs |
| 1 — Soak & operations | 2027-01-01 → 2027-01-31 | 14-day continuous soak with drills, zero unrecoverable incidents |
| 2 — Production readiness | 2027-02-01 → 2027-02-28 | Security-review blockers closed; mainnet deploy procedure rehearsed |
| 3 — Mainnet launch | 2027-03-01 → 2027-03-31 | Chain live on Sui mainnet, first integrations onboarded |

## Phase 0 — Testnet stabilization (now)

- [x] Adjudicate the carrier-drill fix (`aef82a7`): the first green scheduled
      e2e-full run landed 2026-12-14 (run 49424570596 on `49bf592`) with the
      carrier leg passing end to end.
- [x] Clear the dependabot wave (#84–#89: fuzz alloy 2.8.0 family, serde_json,
      minor group) — replicated on one branch (`deps/alloy-2.8.0-wave`), gated
      clean (clippy/tests/move/crap 0-regressed/fuzz build), landed as
      `4a64845` (pushed 2026-12-15). All six PRs closed as superseded with the
      landing SHA; branch deleted. The push-tip CI run on `8232c48`
      (49443454638) is green job-for-job, including the full-stack e2e leg on
      the bumped tree — the wave carries its own acceptance evidence.
- [x] 5 consecutive green scheduled e2e-full runs (funding, compose-up, DA leg,
      forced-inclusion drill, carrier drill, settle — the whole pipeline).
      CLOSED 2026-12-29: the fifth consecutive green scheduled run
      (52539225112 on `ae616ed`, 2026-12-29, green job-for-job including the
      full-stack e2e leg) completed the streak on the tip carrying every
      stabilization fix. The five greens: 51787917826 (`25cf84a`, 12-25,
      first green on the reset tip — run-wallet fix working as designed),
      51945651028 (`fbcbc4b`, 12-26), 52108036610 (`d03b1bb`, 12-27),
      52322990644 (`af7a313`, 12-28, fire drifted three hours late but ran),
      52539225112 (`ae616ed`, 12-29). The streak survived the rotation-drill
      funding race (reset 12-24, run 51589897968 on `d3b4056`): the same-sender
      address-balance reservation race was fixed by the deterministic
      run-wallet derivation, deficit-based funding with execution-status
      verification, and the refill-slack resize.
      reservations stack (the 12-24 02:11 push run 51489216989 shows the
      validator-side shape: "Invalid withdraw reservation ... requires
      18.35 SUI but only 18.34 available", non-retriable; the 12:58 scheduled
      run landed the same race as the post-execution
      `InsufficientFundsForWithdraw` abort, which `ensure_executed` surfaced
      honestly instead of a phantom "funded"). Fix queued on
      `e2e/deterministic-run-wallets` (2026-12-25): the run wallets (walrus
      daemon wallet, staged rotation key) become deterministic derivations of
      the funded key so their SUI/WAL/coin balances carry across runs instead
      of a ~12 SUI per-run giveaway to tempdir-bound wallets, and the staged
      funding turns verify-then-retry (deficit-based, backs off through the
      reservation races, deadline-bounded) instead of aborting on the first
      failed transfer. Green on the tip before this reset: the 12-24 03:19
      push run 51499250405 (`d3b4056`) passed the full-stack leg end to end
      (the funding-verification + refill-slack fixes working as designed); its
      run-level failure was the docker-build job hitting a GitHub 403 flake
      cloning the sui-rust-sdk git dependency inside the container —
      environmental, the same tip builds fine in every other run. Earlier
      greens: 2026-12-19 (50480612337 on `5906f5a`), 12-20 (50618864461, same
      tip), 12-21 (50815502793 on `bbe27a6`), 12-22 (51066444744 on
      `53afe62`) — all green job-for-job.
      The 2026-12-15 scheduled instance never fired (GitHub schedule drift);
      the 12-16 runs bracketed it. The 2026-12-23 01:29 push run
      (51218868464) on the soak-prep tip is NOT a green full-stack run: its
      run-level conclusion was green, but the continue-on-error full-stack
      leg failed in the preflight — the faucet refill fell 1 SUI short of the
      24 SUI floor after 17 rounds (operator at 9.94 SUI at run start).
- [x] Walrus funding leaves the run's critical path: the funded key (a repo
      secret, so its balance carries across runs) tops up in the preflight to
      the combined budget (operator course + walrus targets, 16 SUI) and
      `fund_wallet` moves the fresh daemon wallet's deficit in one transfer
      PTB, with the faucet kept as fallback — a faucet drain window can no
      longer starve the funding phase mid-run. Landed as `5906f5a` (PR #103,
      merged 2026-12-19); its first green scheduled run is 50480612337
      (2026-12-19, `5906f5a`) — the funding phase passed without a faucet
      round.
- [x] Record loadgen baseline numbers (throughput, latency percentiles) in
      docs; re-run after each sequencer change that could move them.
      Baseline recorded in `e2e/README.md` (Loadgen baseline section) from the
      2026-12-14 scheduled run.
- [x] Long-run fuzz campaigns clean on every shipped target (DA wire,
      settlement deadline, rotation state machine, tracker gate, settle
      routing, block-integrity gate, carrier decode when fuzzed). 2026-12-15
      campaign on the wave-branch tree: all nine targets exit 0 — four hit the
      full 60M-exec budget, five the 45-minute cap (exit_sign is ECDSA-bound
      at ~1M execs); zero new crash artifacts.

## Phase 1 — Soak & operations (January 2027)

- [ ] 14-day continuous testnet soak: sequencer + full node running
      uninterrupted; daily rotation drill; weekly halt/recovery drill; every
      incidents post-mortemed in the session report. (Green scheduled-run
      streak: 5 of 5 — complete, Phase 0 closed 2026-12-29: the 12-29 run
      52539225112 on `ae616ed` joins the 12-28 run 52322990644 on
      `af7a313`, the 12-27 run 52108036610 on `d03b1bb`, the 12-26 run
      51945651028 on `fbcbc4b` and the 12-25 run
      51787917826 on `25cf84a`. The reset came from the
      rotation drill's staged-key funding race (same-sender address-balance
      reservations, 2026-12-24); the fix landed on main as `561bca4`/`6477632`/`25cf84a`
      (deterministic run wallets, deficit-based funding). The soak-prep tip `131b079` has no
      green full-stack run yet: the 12-23 01:29 push run's full-stack leg
      failed at preflight and the 12-23 scheduled run failed in the rotation
      drill. The daily rotation
      drill landed in `816dd79` and is green in CI: a full-stack drill
      driving the watcher's claim → adopt → retire ladder live and
      requiring settlement to continue under the swapped key. Its first
      runs exposed and drove three live fixes — the fieldless dynamic-field
      key derivation (`45b2fa4`), the one-byte Field BCS name (`f3f4578`),
      and the sponsor-gas reservation coverage (`816dd79`).)
      Soak prep landed 2026-12-23: the drill library (`e2e/drills.rs`) is
      shared between the e2e and the soak runner, the decision core
      (`e2e/soak.rs`: journal, drill cadence, incident fold, day digests)
      is unit-tested, and `e2e/bin/soak.rs` drives the stack with the
      cadence above — runbook "Soaking" documents the procedure. The
      continuous run itself waits on a long-lived docker host (Phase-2
      operator infrastructure); until one exists the soak is designed and
      unit-tested, not drilled.
- [x] Runbook v1 in docs: deploy, monitor, rotate keys, halt, recover —
      written against the actual binaries and config surface, not plans.
      (`runbook.md`: daily health check, alert response matrix for all 13
      alerts, halt/recovery/rotation/upgrade/refill procedures; a
      validated-vs-assumed section marks what is drilled vs designed.)
- [x] Alerting wired: existing metrics (`podseq_settlement_abort_total`,
      tracker-gate verdicts, DA publish lag, settle cursor age) mapped to
      concrete alert rules with owners. (Started 2026-12-16: a committed
      ruleset, `docker/prometheus-rules.yml`, with its scrape config and a
      `monitoring` compose profile, landed on main as `41b640b`, promtool-
      checked in CI; owner labels assigned per signal class. The
      live-stack exercise is automated: the full-stack e2e brings the
      monitoring profile up mid-run, requires every rule to load and
      evaluate clean, and requires the halt drill's two alert windows
      (`PodseqTargetDown`, `PodseqForceInclusionHalt`) to reach `pending`
      in Prometheus. Landed as `8c5734b` (2026-12-18); its first green
      scheduled run is 50480612337 (2026-12-19), where the leg asserted
      both alerts against the live stack. The January soak re-exercises
      the rules under continuous operation.)
- [x] Upgrade ceremony rehearsal end-to-end on testnet: authorize → upgrade →
      commit → activate via the chain-published package pointer, sequencer and
      relayer following live. **Executed live 2026-12-17** — the rehearsal
      itself caught two ceremony-breaking protocol shifts (single-output
      Upgrade command; typed dynamic-field keys re-addressing per package)
      plus the gas-floor jump; all three fixed and validated in the same run
      (see `cap-rotation.md`, "Live upgrade rehearsal"). The sequencer/relayer
      follower runs against the raw-key pointer from the same landing; the
      January soak re-exercises it under continuous operation.
- [x] Full-node deadline verification exercised against a deliberately
      misbehaving settle path (drill, not just fuzz). **Passed in scheduled
      CI 2026-12-17** (`41b640b` first red: harness compose-flag bug, fixed
      in `105fda0`; second run green): a second podseq in mode="full"
      verifies from Sui + Walrus alone, the OpsCap-gated window narrows to
      the 60 s minimum, a forced entry meets a deliberately stopped
      sequencer, the verdict moves 1 → 2 → 1 around it, the cursor prunes,
      and the full node's sync resumes past the frozen height.

## Phase 2 — Production readiness (February 2027)

- [ ] Security review window: bridge + settlement + rotation Move packages,
      sequencer crash paths, DA store, key custody (K4 custody design).
      Findings triaged; blockers fixed before Phase 3.
      Prep started 2026-12-28: `docs/src/security-review.md` is the review's
      working surface — adversary model, per-surface code map, invariants
      with abort-constant anchors, attack surfaces, the verification
      inventory, and the open questions list. It names the first-priority
      review targets: the bridge vault's crash-recovery interleavings
      (unit-tested only, no live drill in the release/persist window) and
      the header-carried signer key, the one sequencer-supplied value
      full-node verification trusts.
      First review chunk landed 2026-12-29: the bridge target's unit
      coverage now spans both sides of the seam — the relayer's cursor
      persistence is atomic (temp file + rename) with torn-file forensics
      (`bridge_cursors.corrupt`, rewind logged), and the Move release
      window gained replay, cross-type key-independence, and over-reserve
      abort tests. Remaining on this target: a drill that kills the
      relayer inside the release/persist window on a running stack.
      Second chunk landed 2026-12-30: the header-carried signer key, the
      sequencer-supplied value full-node verification trusts, was attacked
      as named. The trust chain held (signature commits to the carried key,
      anchor fail-closed, no keyless/keyed ambiguity); the review found a
      fail-closed liveness break instead — the anchor reads the signer set
      at the clock's now and `RotationState` keeps no history, so heights
      from an expired signer era could never anchor and a full node joining
      after two rotations stalled. Fixed the same day: the anchor is
      path-scoped (`AnchorMode`) — settled DA heights treat it as
      attribution (the height's authorization is `settle` itself), p2p
      announces still gate on it. Full analysis in
      `security-review.md`'s custody surface. Next review targets: the
      relayer-kill drill (open on the bridge target) and the
      settlement/inbox deadline arithmetic.
      Third chunk landed 2026-12-31, on main as `50117e5`: the relayer-kill
      drill — the bridge target's named open item. A fault injector crashes
      the process after a Sui release confirms but before the relayer's
      withdrawal cursor persists, and the drill requires the restart to
      replay the release as a `processed_withdrawals` no-op (exactly-once
      balances and nonce), advance the cursor past the burn log, resume
      settlement, and relay a fresh withdrawal — the crash interleaving that
      was previously unit-tested only as replayed halves. Its acceptance
      scheduled run is 53150130656 (2027-01-01, `50117e5`): green
      job-for-job including the full-stack leg.
      Fourth chunk landed 2027-01-01, on main as `00cdb68` (+ the coverage
      toolchain pin `0ae540a`): the settlement/inbox deadline arithmetic. A
      narrowing left decreasing deadlines behind its boundary — an entry
      submitted under the old wider window outlived the deadlines of the
      entries behind it, and every oldest-only deadline consumer (the settle
      abort, the exit-queue unlock, the full-node verdict) read the boundary
      entry and saw nothing expiring. Fixed by capping pending deadlines at
      the narrowed window (`inbox::cap_pending_deadlines`); the
      submit-time-deadline guarantee is reversed deliberately, with the
      reasoning in `security-review.md`'s settlement surface.
      Fifth chunk (queued branch): the mint-side crash window — the bridge
      target's other named item. A fault injector crashes the process after
      an L2 mint confirms but before the relayer's deposit cursor persists,
      and the drill requires the restart to resync the deposit cursor from
      the token's on-chain mint cursor (`lastMintedDepositNonce`/`mintedAny`,
      the "deposit already minted; syncing cursor" log branch) instead of
      re-sending the mint: the recipient's L2 balance stays at exactly-once,
      the deposit cursor advances past the armed nonce, settlement resumes,
      and a fresh deposit mints end to end.
      Remaining review target: the exit-queue payout authorization seam.
- [ ] Sui mainnet package deployment procedure written and rehearsed on
      testnet: settlement, bridge, rotation — including the upgrade-cap
      custody handoff.
- [ ] Walrus mainnet storage: client config against mainnet nodes, blob
      lifecycle + cost model documented.
      Started 2026-12-26: `docs/src/walrus-mainnet.md` documents the mainnet
      client config (canonical system/staking objects, RPC), the write-path
      gap (no public mainnet publisher; the sequencer self-hosts an
      authenticated publisher), blob lifecycle on 14-day epochs, and the cost
      model at live epoch-46 prices (per-blob metadata dominates small
      batches; batch size and retention are the levers; the age flush is a
      correctness bound, not a cost knob). The item stays open until the
      config is exercised against mainnet nodes in the Phase-2 deploy
      rehearsal.
      Continued 2026-12-27: `walrus info` re-checked live (epoch 46, prices
      unchanged, epoch window 2026-12-15 → 2026-12-29) and the cost model
      corrected — the derived WAL figures had priced one billed unit per
      encoded MiB, while `walrus info`'s example prices show billed units
      running ~1.15x the encoded size; the tables now use a linear billed-units
      model that reproduces the printed price points within 3%.
      `blob-status` triage is validated against mainnet nodes (clean
      stored/not-stored verdicts from this host). The blob-retention
      extension procedure is now in the runbook; it is not yet rehearsed
      against a live blob (no funded mainnet WAL on this host) and is planned
      for the deploy rehearsal, which also covers the recovery read and the
      write path.
- [ ] Operator infrastructure: production hosts, key custody per the K4
      design, backup/restore drill executed.
- [ ] Docs: getting-started, operator guide, and network reference gain
      mainnet sections.

## Phase 3 — Mainnet launch (March 2027)

- [ ] Deploy the package suite on Sui mainnet; bootstrap bridge predeploys.
- [ ] Sequencer live with forced inclusion exercised on mainnet from day one.
- [ ] Two-week heightened operations: daily public health report, rollback
      posture rehearsed, on-call rotation staffed.
- [ ] First integrations onboarded (DEX + launchpad track).

## Standing directives (every session)

1. Scheduled CI is the arbiter: each session verifies the latest scheduled
   e2e-full result and triages any red before new work.
2. Dependabot PRs never accumulate: merge or dismiss-with-rationale within a
   day of opening.
3. Nothing merges without the full gate; nothing merges with a red scheduled
   run whose cause is not understood and noted.
