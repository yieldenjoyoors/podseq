//! Operator-key run budget: what one full-stack e2e run costs the funded
//! Sui key, sized against measured costs so the preflight refills to a
//! balance that carries the WHOLE course instead of starving mid-deploy.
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

use crate::walrus::REFILL_SLACK_ROUNDS;

/// One SUI in MIST; also the faucet payout per PoW round.
const ONE_SUI_MIST: u64 = 1_000_000_000;

/// The settlement auto-deploy publish alone, observed live: the required
/// gas budget the node logged when the funded key could not cover it
/// (2026-12-10 scheduled CI run, `podseq::settlement` deploy retries).
pub const DEPLOY_BUDGET_MIST: u64 = 1_254_862_400;

/// Per-settle cost (settle + state-root anchor), live bench 2026-11-19.
pub const SETTLE_BUDGET_MIST: u64 = 4_549_545;

/// Settles in one e2e course: ~17 minutes at the ~2 s production cadence
/// (the observed CI run length from bring-up to evidence upload).
pub const RUN_SETTLES: u64 = 500;

/// The drill legs the run exercises beyond settling, from the live bench:
/// deposit + withdraw relay, forced-tx submit, window narrow, exit request
/// + redeem + skip valve (~0.02 SUI measured; doubled as headroom).
pub const DRILL_LEGS_BUDGET_MIST: u64 = 40_000_000;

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

/// Faucet rounds the refill needs to reach the run budget: the whole-SUI
/// ceiling of the deficit, plus [`REFILL_SLACK_ROUNDS`] spare rounds (a
/// failed round consumes its slot without aborting — drain windows). Zero
/// when the balance already covers the budget.
#[must_use]
pub fn operator_refill_rounds(balance_mist: u64) -> u32 {
    let deficit = operator_run_budget_mist().saturating_sub(balance_mist);
    if deficit == 0 {
        0
    } else {
        deficit.div_ceil(ONE_SUI_MIST) as u32 + REFILL_SLACK_ROUNDS
    }
}

/// The exact `faucet-refill` helper invocation that tops the operator key
/// up to the run budget, for the preflight to spawn.
#[must_use]
pub fn refill_helper_args(rpc_url: &str, recipient: &str, balance_mist: u64) -> Vec<String> {
    [
        "--rpc".to_string(),
        rpc_url.to_string(),
        "--recipient".to_string(),
        recipient.to_string(),
        "--min-mist".to_string(),
        operator_run_budget_mist().to_string(),
        "--max-rounds".to_string(),
        operator_refill_rounds(balance_mist).to_string(),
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
        assert_eq!(operator_refill_rounds(operator_run_budget_mist()), 0);
        assert_eq!(operator_refill_rounds(u64::MAX / 2), 0);
    }

    #[test]
    fn rounds_are_deficit_ceiling_plus_slack() {
        // Drained: 6 SUI deficit -> 6 rounds + 2 slack.
        assert_eq!(operator_refill_rounds(0), 8);
        // 2.5 SUI on a 6 SUI budget: 3.5 SUI deficit -> 4 + 2.
        assert_eq!(operator_refill_rounds(2_500_000_000), 6);
        // One round short: 1 + 2.
        assert_eq!(operator_refill_rounds(5_900_000_000), 3);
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
                "6000000000",
                "--max-rounds",
                "6",
            ]
        );
    }

    #[test]
    fn helper_args_skip_refill_when_funded() {
        let args = refill_helper_args("http://rpc:443", "0xabc", operator_run_budget_mist());
        assert_eq!(
            args,
            vec![
                "--rpc",
                "http://rpc:443",
                "--recipient",
                "0xabc",
                "--min-mist",
                "6000000000",
                "--max-rounds",
                "0",
            ]
        );
    }
}
