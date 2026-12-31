//! Operator-key run budget: what one full-stack e2e run costs the funded
//! Sui key, sized against measured costs so the preflight refills to a
//! balance that carries the WHOLE course — the operator's own deploy +
//! settle + drill spend AND the walrus wallet's funding target, which the
//! run pulls from this key by transfer instead of grinding the faucet
//! mid-run (see `walrus::fund_wallet`).
//!
//! The old 0.1 SUI threshold dated from when the auto-deploy publish cost
//! ~0.03 SUI. The deploy ceremony now entombs both caps plus the UpgradeCap
//! and initializes the exit queue inside `deploy()`, and the observed
//! publish budget alone is 1.254 SUI (2026-12-10 CI run: the node retried
//! `insufficient SUI balance .. required budget 1254862400` every 15 s until
//! the auto-deploy timeout). A key at 0.287 SUI passed the old threshold and
//! died in deploy; a funded-enough-for-deploy key would then starve during
//! the settle course. The budget is the whole measured course plus margin,
//! rounded up to whole SUI (the faucet pays 1 SUI units and the refill
//! rounds step in 1 SUI increments — a fractional target strands a
//! fractional deficit no round can close).

use crate::walrus::{total_target_mist, FundingTargets, REFILL_SLACK_ROUNDS};

/// One SUI in MIST; also the faucet payout per PoW round.
const ONE_SUI_MIST: u64 = 1_000_000_000;

/// The settlement auto-deploy publish alone, observed live: the required
/// gas budget the node logged when the funded key could not cover it
/// (2026-12-10 scheduled CI run, `podseq::settlement` deploy retries).
pub const DEPLOY_BUDGET_MIST: u64 = 1_254_862_400;

/// The staged rotation key's funding, moved by transfer at drill start. The
/// staged key pays its own claim and retire PTBs plus every post-adopt
/// settle (the settlement signer adopts it for the rest of the run): at the
/// measured per-settle cost a 2 SUI balance carries hours of settling. A
/// fixed transfer, so unlike the course budgets this term needs no margin —
/// it rides the combined budget exactly. Since the staged key became a
/// deterministic child of the funded key, this is the FIRST-run worst case:
/// the drill funds only the measured shortfall, and the unspent balance
/// carries across runs instead of dying with the run's tempdir.
pub const STAGED_KEY_FUNDING_MIST: u64 = 2_000_000_000;

/// Per-settle cost (settle + state-root anchor), live bench 2026-11-19.
pub const SETTLE_BUDGET_MIST: u64 = 4_549_545;

/// Settles in one e2e course: ~17 minutes at the ~2 s production cadence
/// (the observed CI run length from bring-up to evidence upload).
pub const RUN_SETTLES: u64 = 500;

/// The drill legs the run exercises beyond settling, from the live bench:
/// deposit and withdraw relay, forced-tx submit, window narrow, exit request,
/// redeem, skip valve (~0.02 SUI measured; doubled as headroom), plus the
/// relayer-kill drill's two deposit-to-burn rounds and their releases
/// (2026-12-31, ~0.03 SUI measured against the per-tx floor).
pub const DRILL_LEGS_BUDGET_MIST: u64 = 80_000_000;

/// Margin over the computed course: latency spikes add settles and the
/// faucet occasionally pays a round late.
const RUN_BUDGET_MARGIN_NUM: u64 = 3;
const RUN_BUDGET_MARGIN_DEN: u64 = 2;

/// The balance the funded operator key needs before a run may start.
///
/// Derived from the measured course with [`RUN_BUDGET_MARGIN`], rounded up
/// to whole SUI.
#[must_use]
pub fn operator_run_budget_mist() -> u64 {
    let course = DEPLOY_BUDGET_MIST + RUN_SETTLES * SETTLE_BUDGET_MIST + DRILL_LEGS_BUDGET_MIST;
    let margined = course * RUN_BUDGET_MARGIN_NUM / RUN_BUDGET_MARGIN_DEN;
    margined.div_ceil(ONE_SUI_MIST) * ONE_SUI_MIST
}

/// The walrus wallet's whole funding target (`FundingTargets::defaults()`):
/// the gas floor plus the WAL conversion plus the materialized top-up coins.
#[must_use]
pub fn walrus_funding_target_mist() -> u64 {
    total_target_mist(&FundingTargets::defaults())
}

/// The sponsor-gas reserve the operator's ADDRESS balance must keep past the
/// computed course. Accumulator-form PTBs reserve their gas against the
/// balance ledger (owned Coin objects excluded — the faucet credits the
/// ledger, so mid-run there are no discrete coins to spend), and the SDK's
/// implicit budget is a ~4.7 SUI phantom: the 2026-12-21 staging leg
/// reserved 6.67 SUI for a 2 SUI transfer against a 6.66 SUI balance. This
/// term keeps every late-run reservation whole-SUI-covered.
const SPONSOR_RESERVE_MIST: u64 = 6_000_000_000;

/// The balance the funded key carries before a run may start: its own course
/// budget plus the walrus wallet's funding target plus the staged rotation
/// key's funding plus the sponsor-gas reserve. The run pulls the walrus
/// funding and the staged-key funding from this key by transfer (one PTB
/// each) instead of grinding the faucet mid-run — the 2026-12-18 scheduled
/// run died in the walrus-funding phase when a faucet drain window left a
/// fresh wallet 7 of 10 SUI short after 12 rounds. The key is a repo secret,
/// so its unspent balance carries across runs and the preflight tops up only
/// the previous run's real spend. Both child wallets are deterministic
/// derivations of this key now (see `walrus::derive_run_wallet_scalar`), so
/// their SUI, WAL, and coin balances also carry: the combined budget is the
/// FIRST-run worst case, and the steady-state drain per run is the course
/// plus the real child-wallet deficits (a fraction of the former ~12 SUI
/// per-run giveaway to wallets that died with their tempdirs).
#[must_use]
pub fn combined_run_budget_mist() -> u64 {
    operator_run_budget_mist()
        + walrus_funding_target_mist()
        + STAGED_KEY_FUNDING_MIST
        + SPONSOR_RESERVE_MIST
}

/// Faucet rounds the preflight refill needs to reach the combined run
/// budget: the whole-SUI ceiling of the deficit, plus [`REFILL_SLACK_ROUNDS`]
/// spare rounds (a failed round consumes its slot without aborting — drain
/// windows). Zero when the balance already covers the budget.
#[must_use]
pub fn preflight_refill_rounds(balance_mist: u64) -> u32 {
    let deficit = combined_run_budget_mist().saturating_sub(balance_mist);
    if deficit == 0 {
        0
    } else {
        deficit.div_ceil(ONE_SUI_MIST) as u32 + REFILL_SLACK_ROUNDS
    }
}

/// The exact `faucet-refill` helper invocation that tops the operator key
/// up to the combined run budget, for the preflight to spawn.
#[must_use]
pub fn refill_helper_args(rpc_url: &str, recipient: &str, balance_mist: u64) -> Vec<String> {
    [
        "--rpc".to_string(),
        rpc_url.to_string(),
        "--recipient".to_string(),
        recipient.to_string(),
        "--min-mist".to_string(),
        combined_run_budget_mist().to_string(),
        "--max-rounds".to_string(),
        preflight_refill_rounds(balance_mist).to_string(),
    ]
    .to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_covers_the_measured_course() {
        let course = DEPLOY_BUDGET_MIST + RUN_SETTLES * SETTLE_BUDGET_MIST + DRILL_LEGS_BUDGET_MIST;
        assert!(
            operator_run_budget_mist() >= course,
            "budget {} below the measured course {course}",
            operator_run_budget_mist()
        );
    }

    #[test]
    fn budget_is_whole_sui() {
        assert_eq!(
            operator_run_budget_mist() % ONE_SUI_MIST,
            0,
            "fractional budget strands a deficit no 1-SUI round can close"
        );
    }

    #[test]
    fn budget_pins_the_sizing() {
        // Deliberate pin: a cost change must edit the derivation inputs and
        // this expectation together.
        assert_eq!(operator_run_budget_mist(), 6_000_000_000);
    }

    #[test]
    fn rounds_zero_when_funded() {
        assert_eq!(preflight_refill_rounds(combined_run_budget_mist()), 0);
        assert_eq!(preflight_refill_rounds(u64::MAX / 2), 0);
    }

    #[test]
    fn rounds_are_deficit_ceiling_plus_slack() {
        // Drained: 24 SUI deficit (operator course + walrus targets + the
        // staged rotation key's funding + the sponsor-gas reserve) -> 24
        // rounds + 6 slack.
        assert_eq!(preflight_refill_rounds(0), 30);
        // 2.5 SUI on a 24 SUI budget: 21.5 SUI deficit -> 22 + 6.
        assert_eq!(preflight_refill_rounds(2_500_000_000), 28);
        // One round short: 1 + 6.
        assert_eq!(preflight_refill_rounds(23_900_000_000), 7);
    }

    #[test]
    fn staged_key_funding_is_pinned_and_exact() {
        // Deliberate pin: the staged key needs its own gas for the claim and
        // retire PTBs plus the post-adopt settle tail; 2 SUI covers it with
        // wide margin at the measured per-settle cost. Unlike the course
        // budgets this term is a fixed transfer, so it rides the combined
        // budget un-margined.
        assert_eq!(STAGED_KEY_FUNDING_MIST, 2_000_000_000);
    }

    #[test]
    fn combined_budget_pins_operator_course_plus_walrus_targets() {
        // Deliberate pin: a cost change must edit the derivation inputs and
        // this expectation together. The combined budget is what the key
        // carries before a run: its own course plus the walrus wallet's
        // funding target, which the run pulls from this key by transfer, plus
        // the staged rotation key's funding (also moved by transfer), plus
        // the sponsor-gas reserve that keeps accumulator reservations covered
        // mid-run.
        assert_eq!(walrus_funding_target_mist(), 10_000_000_000);
        assert_eq!(combined_run_budget_mist(), 24_000_000_000);
        assert_eq!(
            combined_run_budget_mist(),
            operator_run_budget_mist()
                + walrus_funding_target_mist()
                + STAGED_KEY_FUNDING_MIST
                + 6_000_000_000
        );
    }

    #[test]
    fn helper_args_carry_budget_and_derived_rounds() {
        let args = refill_helper_args("http://rpc:443", "0xabc", 2_500_000_000);
        assert_eq!(
            args,
            vec![
                "--rpc",
                "http://rpc:443",
                "--recipient",
                "0xabc",
                "--min-mist",
                "24000000000",
                "--max-rounds",
                "28",
            ]
        );
    }

    #[test]
    fn helper_args_skip_refill_when_funded() {
        let args = refill_helper_args("http://rpc:443", "0xabc", combined_run_budget_mist());
        assert_eq!(
            args,
            vec![
                "--rpc",
                "http://rpc:443",
                "--recipient",
                "0xabc",
                "--min-mist",
                "24000000000",
                "--max-rounds",
                "0",
            ]
        );
    }
}
