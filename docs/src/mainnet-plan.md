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
- [ ] 5 consecutive green scheduled e2e-full runs (funding, compose-up, DA leg,
      forced-inclusion drill, carrier drill, settle — the whole pipeline).
      Count: 0 (reset). The 2026-12-14 scheduled run (#502 on `49bf592`) was
      the first; #506 (2026-12-16 01:45 UTC) and #507 (2026-12-16 16:30 UTC)
      followed green job-for-job on `41b640b`, including the full-stack e2e
      leg both times; the 2026-12-17 12:07 UTC run (50049057067 on `642c7e4`)
      made it four. The 2026-12-18 11:47 UTC run (50288921108, same commit
      `642c7e4`) went red in the walrus-funding phase — a testnet faucet
      drain window let a fresh daemon wallet collect only 7 of its 10 SUI
      target through 12 refill rounds (1680 s), and the phase bailed. Same
      commit was green the day before, so this is infrastructure, not a code
      regression; triaged from the evidence artifact. (The 2026-12-15
      scheduled instance never fired — GitHub schedule drift; the 12-16 runs
      bracket it.) The streak restarts at the next green run.
- [ ] Walrus funding leaves the run's critical path: the funded key (a repo
      secret, so its balance carries across runs) tops up in the preflight to
      the combined budget (operator course + walrus targets, 16 SUI) and
      `fund_wallet` moves the fresh daemon wallet's deficit in one transfer
      PTB, with the faucet kept as fallback — a faucet drain window can no
      longer starve the funding phase mid-run. Queued 2026-12-19 on
      `ops/walrus-funding-operator-transfer`; unticked until its first green
      scheduled run.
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
      incident post-mortemed in the session report. (Green scheduled-run
      streak: 4 of 5 as of 2026-12-18 — the 12-15 scheduled instance never
      fired; schedule drift is under watch.)
- [x] Runbook v1 in docs: deploy, monitor, rotate keys, halt, recover —
      written against the actual binaries and config surface, not plans.
      (`runbook.md`: daily health check, alert response matrix for all 13
      alerts, halt/recovery/rotation/upgrade/refill procedures; a
      validated-vs-assumed section marks what is drilled vs designed.)
- [ ] Alerting wired: existing metrics (`podseq_settlement_abort_total`,
      tracker-gate verdicts, DA publish lag, settle cursor age) mapped to
      concrete alert rules with owners. (Started 2026-12-16: a committed
      ruleset, `docker/prometheus-rules.yml`, with its scrape config and a
      `monitoring` compose profile, landed on main as `41b640b`, promtool-
      checked in CI; owner labels assigned per signal class. Left unticked
      until a soak run exercises the rules against a live stack. The
      live-stack exercise itself is now automated: the full-stack e2e brings
      the monitoring profile up mid-run, requires every rule to load and
      evaluate clean and the halt drill's two alert windows
      (`PodseqTargetDown`, `PodseqForceInclusionHalt`) to reach `pending` in
      Prometheus — queued on `ops/monitoring-e2e-leg`, unticked until its
      first green scheduled run.)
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
- [ ] Sui mainnet package deployment procedure written and rehearsed on
      testnet: settlement, bridge, rotation — including the upgrade-cap
      custody handoff.
- [ ] Walrus mainnet storage: client config against mainnet nodes, blob
      lifecycle + cost model documented.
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
