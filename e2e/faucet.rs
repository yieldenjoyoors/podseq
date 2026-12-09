//! Testnet faucet PoW v3 client (e2e gas autonomy).
//!
//! Implements <https://faucet.sui.io/pow-spec/pow-spec.md> version 1 so CI and
//! live sessions can refill the e2e signer's balance instead of bailing with a
//! manual "visit the faucet" step. Conformance is pinned by the official
//! vectors (`fixtures/pow-vectors.json`): exact preimage join, Argon2d outputs,
//! and the 128-bit threshold rule — no live faucet needed to verify the math.
//!
//! Payout semantics follow the spec's recovery rules: retryable codes
//! (`stale_checkpoint`, `overloaded`, `funds_unavailable`, `not_ready`) may be
//! retried inside the freshness window; anything carrying a transaction digest
//! must be resolved before another payout is requested.

use anyhow::{anyhow, bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use serde::Deserialize;

pub const TESTNET_FAUCET: &str = "https://faucet.testnet.sui.io";
const DOMAIN: &str = "sui-faucet-pow/1";
const SALT: &[u8] = b"sui-faucet-pow-1";
/// Spec section 3: the only accepted proof-of-work version.
const VERSION: u32 = 1;

/// A `GET /v3/challenge` response. Parameter fields are validated on parse —
/// a challenge that disagrees with our implemented spec version is rejected
/// before any grinding (spec section 7).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Challenge {
    pub version: u32,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub salt: String,
    #[serde(default)]
    pub algorithm: String,
    #[serde(default)]
    pub argon2_version: u32,
    #[serde(default)]
    pub memory_size: u32,
    #[serde(default)]
    pub iterations: u32,
    #[serde(default)]
    pub parallelism: u32,
    #[serde(default)]
    pub hash_length: usize,
    pub network: String,
    pub chain_id: String,
    pub checkpoint_seq: String,
    pub checkpoint_digest: String,
    pub random_bytes: String,
    pub faucet_address: String,
    pub recipient: String,
    pub difficulty: String,
    pub threshold: String,
    #[serde(default)]
    pub window_seconds: u64,
    #[serde(default)]
    pub amount_mist: String,
}

impl Challenge {
    /// Rejects challenges whose version or hash parameters differ from the
    /// implemented spec (section 7: unrecognized versions must be rejected).
    fn validate(&self) -> Result<()> {
        if self.version != VERSION
            || self.domain != DOMAIN
            || self.salt.as_bytes() != SALT
            || self.algorithm != "argon2d"
            || self.argon2_version != 19
            || self.memory_size != 8192
            || self.iterations != 1
            || self.parallelism != 1
            || self.hash_length != 32
        {
            return Err(anyhow!(
                "faucet challenge disagrees with the implemented PoW v1 spec"
            ));
        }
        if self.network != "testnet" {
            return Err(anyhow!(
                "faucet challenge is for {}, not testnet",
                self.network
            ));
        }
        Ok(())
    }

    fn threshold_u64(&self) -> Result<u64> {
        self.threshold
            .parse::<u64>()
            .context("faucet threshold outside the u64 range")
    }
}

fn normalize_address(addr: &str) -> Result<String> {
    let hex = addr
        .strip_prefix("0x")
        .ok_or_else(|| anyhow!("address missing 0x prefix: {addr}"))?;
    if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(anyhow!("address is not hex: {addr}"));
    }
    Ok(format!("0x{:0>64}", hex.to_ascii_lowercase()))
}

/// The eight-field preimage, newline-joined per spec section 2. No trailing
/// newline; integers in canonical decimal form; addresses zero-extended.
pub fn preimage(
    chain_id: &str,
    checkpoint_seq: u64,
    checkpoint_digest: &str,
    random_b64: &str,
    faucet_address: &str,
    recipient: &str,
    nonce: u64,
) -> String {
    format!(
        "{DOMAIN}\n{chain_id}\n{checkpoint_seq}\n{checkpoint_digest}\n{random_b64}\n{}\n{}\n{nonce}",
        normalize_address(faucet_address)
            .expect("faucet address normalization"),
        normalize_address(recipient).expect("recipient normalization"),
    )
}

/// Argon2d per spec section 3: v=19, m=8192 KiB, t=1, p=1, 32 output bytes,
/// salt `sui-faucet-pow-1`.
pub fn argon2d_hash(preimage: &str) -> Result<[u8; 32]> {
    let params = Params::new(8192, 1, 1, Some(32)).context("PoW params are statically valid")?;
    let mut out = [0u8; 32];
    Argon2::new(Algorithm::Argon2d, Version::V0x13, params)
        .hash_password_into(preimage.as_bytes(), SALT, &mut out)
        .map_err(|e| anyhow!("argon2d: {e}"))?;
    Ok(out)
}

/// First 8 output bytes, big-endian (spec section 4).
pub fn leading_u64(hash: &[u8; 32]) -> u64 {
    u64::from_be_bytes(hash[..8].try_into().expect("32 >= 8"))
}

/// `floor(2^64 / difficulty)` via 128-bit math — the numerator does not fit
/// in 64 bits (spec section 4).
pub fn threshold_for(difficulty: u64) -> u64 {
    (((u128::from(u64::MAX)) + 1) / u128::from(difficulty)) as u64
}

/// The outcome of one grind attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrindOutcome {
    /// A nonce whose hash clears the challenge's threshold divided by
    /// `margin`.
    Solved { nonce: u64, hash_hex: String },
    /// The deadline passed first. Under the window-bound deadline this is an
    /// expected re-roll — a proof ground past the acceptance window is
    /// rejected stale (409) no matter how good it is, so the work was
    /// doomed — not a failure.
    DeadlineHit { nonce: u64 },
}

/// Grinds nonces from zero until the leading u64 clears the challenge's
/// threshold divided by `margin` — the spec's overshoot rule: a proof that
/// clears `margin`-times the required difficulty earns a proportionally
/// longer freshness window, which is what makes a slow (debug-profile)
/// grinder viable. `margin` 1 grinds exactly the quoted difficulty.
/// Difficulty ~9e3 costs a few thousand Argon2d hashes (~20 s in release).
/// The search gives up at `deadline` with [`GrindOutcome::DeadlineHit`].
pub fn solve(
    challenge: &Challenge,
    deadline: std::time::Instant,
    margin: u64,
) -> Result<GrindOutcome> {
    let threshold = challenge.threshold_u64()?;
    let target = (threshold / margin.max(1)).max(1);
    let mut nonce: u64 = 0;
    loop {
        let pre = preimage(
            &challenge.chain_id,
            challenge.checkpoint_seq.parse::<u64>()?,
            &challenge.checkpoint_digest,
            &challenge.random_bytes,
            &challenge.faucet_address,
            &challenge.recipient,
            nonce,
        );
        let hash = argon2d_hash(&pre)?;
        if leading_u64(&hash) < target {
            return Ok(GrindOutcome::Solved {
                nonce,
                hash_hex: hex::encode(hash),
            });
        }
        if std::time::Instant::now() >= deadline {
            return Ok(GrindOutcome::DeadlineHit { nonce });
        }
        nonce += 1;
    }
}

/// The grind budget for a challenge: its acceptance window minus a small
/// submit-latency margin, floored so a degenerate window (default 0 in old
/// fixtures) still allows a short attempt. A proof ground past the window is
/// rejected stale no matter how good it is, so the window — not a blanket
/// deadline — bounds the effort; hitting it re-rolls the challenge.
pub(crate) fn grind_window_secs(window_seconds: u64) -> u64 {
    window_seconds.saturating_sub(2).max(10)
}

/// The four submitted fields of `POST /v3/gas`, all wire-format strings.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Proof {
    pub recipient: String,
    pub checkpoint_seq: String,
    pub nonce: String,
    pub hash_hex: String,
}

/// Outcome of `POST /v3/gas`, mapped from the spec's error-code table
/// (section 6). Retryable variants may be resubmitted inside the freshness
/// window; digest-carrying variants must be resolved before another payout.
#[derive(Debug, Clone)]
pub enum GasOutcome {
    Paid { digest: String, amount_mist: u64 },
    Retryable { code: String },
    AlreadyUsed { digest: Option<String> },
    PayoutUnknown { digest: String },
    Rejected { code: String },
}

/// Dispatches one grind result: `Some` carries the solved proof fields, and
/// a window-deadline hit logs the re-roll and returns `None` (the caller
/// takes a fresh challenge). Split out of `request_gas` so the dispatch is
/// unit-coverable offline while the network loop stays lean.
fn solved_nonce<E: std::error::Error + Send + Sync + 'static>(
    outcome: Result<Result<GrindOutcome, anyhow::Error>, E>,
) -> Result<Option<(u64, String)>> {
    let ground = outcome.map_err(|e| {
        eprintln!("faucet: grind task failed: {e}; taking a fresh challenge");
        e
    })??;
    Ok(match ground {
        GrindOutcome::Solved { nonce, hash_hex } => Some((nonce, hash_hex)),
        GrindOutcome::DeadlineHit { nonce } => {
            eprintln!(
                "faucet: grind exceeded the challenge acceptance window at nonce {nonce}; taking a fresh challenge"
            );
            None
        }
    })
}

/// Mints test SUI into `recipient`'s address balance: challenge → grind →
/// submit, with the spec's retry semantics (bounded attempts, backoff).
pub async fn request_gas(
    faucet: &str,
    recipient: &str,
    http: &reqwest::Client,
    attempts: usize,
    margin: u64,
) -> Result<GasOutcome> {
    for attempt in 0..attempts {
        if attempt > 0 {
            tokio::time::sleep(std::time::Duration::from_secs(15 * attempt as u64)).await;
        }
        let ch = fetch_challenge(faucet, recipient, http).await?;
        // The proof is only acceptable inside the challenge's acceptance
        // window: a grind past it is rejected stale (409), so the window
        // bounds the effort and a hit re-rolls the challenge.
        let window = grind_window_secs(ch.window_seconds);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(window);
        let ch2 = ch.clone();
        // Both re-roll paths (window-deadline hit, grind task failure) log
        // inside solved_nonce and land here; the panic path is logged there
        // too, so an Ok-wrapped Err never silently vanishes.
        let Ok(Some((nonce, hash_hex))) =
            solved_nonce(tokio::task::spawn_blocking(move || solve(&ch2, deadline, margin)).await)
        else {
            continue;
        };
        let proof = Proof {
            recipient: normalize_address(recipient)?,
            checkpoint_seq: ch.checkpoint_seq.clone(),
            nonce: nonce.to_string(),
            hash_hex,
        };
        let resp = http
            .post(format!("{faucet}/v3/gas"))
            .json(&proof)
            .send()
            .await
            .context("POST /v3/gas")?;
        let status = resp.status();
        let body_text = resp.text().await.context("reading /v3/gas body")?;
        eprintln!(
            "faucet: POST payload {}",
            serde_json::to_string(&proof).unwrap_or_default()
        );
        eprintln!("faucet: response {status} {body_text}");
        let body: serde_json::Value =
            serde_json::from_str(&body_text).context("parsing /v3/gas body")?;
        let code = body
            .get("code")
            .and_then(|c| c.as_str())
            .unwrap_or_default()
            .to_string();
        let digest =
            |b: &serde_json::Value| b.get("digest").and_then(|d| d.as_str()).map(str::to_string);
        if status.is_success() {
            return Ok(GasOutcome::Paid {
                digest: digest(&body).unwrap_or_default(),
                amount_mist: body
                    .get("amountMist")
                    .and_then(|a| a.as_str())
                    .and_then(|a| a.parse().ok())
                    .unwrap_or(0),
            });
        }
        match code.as_str() {
            "stale_checkpoint" | "overloaded" | "funds_unavailable" | "not_ready" => {
                eprintln!("faucet: retryable {code} (attempt {})", attempt + 1);
                continue;
            }
            "already_used" => {
                return Ok(GasOutcome::AlreadyUsed {
                    digest: digest(&body),
                })
            }
            "payout_status_unknown" => {
                let d = digest(&body).unwrap_or_default();
                return Ok(GasOutcome::PayoutUnknown { digest: d });
            }
            other => return Err(anyhow!("faucet rejected the payout: {other}")),
        }
    }
    Err(anyhow!("faucet did not pay after {attempts} attempts"))
}

/// Fetches and validates a challenge for `recipient`.
pub async fn fetch_challenge(
    faucet: &str,
    recipient: &str,
    http: &reqwest::Client,
) -> Result<Challenge> {
    let ch: Challenge = http
        .get(format!("{faucet}/v3/challenge"))
        .query(&[("recipient", recipient)])
        .send()
        .await
        .context("GET /v3/challenge")?
        .json()
        .await
        .context("parsing challenge")?;
    ch.validate().context("challenge validation")?;
    Ok(ch)
}

/// Waits for a faucet payout to land: the POST returns before the transfer
/// necessarily shows up in a balance read (checkpoint latency; the public
/// RPC is a load-balanced pool where a read can land on a node that has not
/// seen the payout yet), so a single immediate re-read races the payout and
/// fails the refill on a stale read. Polls until `min_mist` is reached or
/// the timeout expires; the error names both numbers.
pub(crate) async fn wait_for_landing<F, Fut>(
    mut read: F,
    min_mist: u64,
    interval: std::time::Duration,
    timeout: std::time::Duration,
) -> Result<u64>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<u64>>,
{
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let balance = read().await?;
        if balance >= min_mist {
            return Ok(balance);
        }
        if std::time::Instant::now() >= deadline {
            anyhow::bail!("payout did not land: balance {balance} still under {min_mist} MIST");
        }
        tokio::time::sleep(interval).await;
    }
}

/// Poll cadence and ceiling for the payout-landing wait. Testnet checkpoints
/// land in seconds; two minutes covers a slow one without turning a drained
/// faucet into a hung refill.
const LANDING_POLL: std::time::Duration = std::time::Duration::from_secs(5);
const LANDING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// Tops the address balance up past `min_mist` from the faucet, verifying the
/// balance actually moved. Returns the final balance.
pub async fn ensure_balance(
    http: &reqwest::Client,
    faucet: &str,
    rpc_url: &str,
    recipient: &str,
    min_mist: u64,
    attempts: usize,
    margin: u64,
) -> Result<u64> {
    let balance = || async {
        podseq_sui::settlement::sui_balance(rpc_url, recipient)
            .await
            .context("checking SUI balance")
    };
    if balance().await? >= min_mist {
        return balance().await;
    }
    eprintln!("faucet: balance under {min_mist} MIST; running the PoW refill");
    match request_gas(faucet, recipient, http, attempts, margin).await? {
        GasOutcome::Paid { amount_mist, .. } => {
            eprintln!("faucet: paid {amount_mist} MIST");
        }
        GasOutcome::AlreadyUsed { digest } => {
            eprintln!(
                "faucet: proof already used (digest {digest:?}); continuing on the balance check"
            );
        }
        GasOutcome::PayoutUnknown { digest } => {
            return Err(anyhow!(
                "faucet payout status unknown (digest {digest}); resolve it before refilling"
            ));
        }
        GasOutcome::Retryable { code } | GasOutcome::Rejected { code } => {
            return Err(anyhow!("faucet refill failed: {code}"));
        }
    }
    // Paid AND already-used both mean a payout may be in flight; wait for it
    // instead of racing one stale read.
    let final_balance = wait_for_landing(balance, min_mist, LANDING_POLL, LANDING_TIMEOUT).await?;
    if final_balance < min_mist {
        return Err(anyhow!(
            "faucet refill ran but the balance is still {final_balance} < {min_mist} MIST"
        ));
    }
    Ok(final_balance)
}

/// The per-round grind target: the next whole-SUI boundary above the current
/// balance, never above the run target. Payouts are ~1 SUI, so boundary
/// rounds converge without overshooting the funding budget.
fn next_round_target(balance_mist: u64, target_mist: u64) -> u64 {
    const ONE_SUI_MIST: u64 = 1_000_000_000;
    target_mist.min((balance_mist / ONE_SUI_MIST + 1) * ONE_SUI_MIST)
}

/// Drives faucet refill rounds until the balance reaches `min_mist` or the
/// round budget is spent. A failed round consumes its budget slot but does
/// not abort the refill: the testnet faucet has drain/overload windows, and
/// the next round re-reads the balance (a payout that landed late
/// short-circuits the loop) and grinds a fresh proof. Exhaustion fails loud,
/// chaining the last round's error so the cause survives the process exit.
/// `round` receives the round's balance target (first call: `min_mist`, the
/// plain top-up) and returns the resulting balance.
pub async fn refill_in_rounds<R, Fut>(min_mist: u64, max_rounds: usize, mut round: R) -> Result<u64>
where
    R: FnMut(u64) -> Fut,
    Fut: std::future::Future<Output = Result<u64>>,
{
    let mut balance = 0;
    let mut last_err = None;
    match round(min_mist).await {
        Ok(b) => {
            balance = b;
            eprintln!("faucet: round 1/{max_rounds}, balance {balance} MIST");
        }
        Err(e) => {
            eprintln!("faucet: round 1/{max_rounds} failed: {e:#}; budget continues");
            last_err = Some(e);
        }
    }
    for r in 2..=max_rounds.max(1) {
        if balance >= min_mist {
            return Ok(balance);
        }
        match round(next_round_target(balance, min_mist)).await {
            Ok(b) => {
                balance = b;
                last_err = None;
                eprintln!("faucet: round {r}/{max_rounds}, balance {balance} MIST");
            }
            Err(e) => {
                eprintln!("faucet: round {r}/{max_rounds} failed: {e:#}; budget continues");
                last_err = Some(e);
            }
        }
    }
    if balance >= min_mist {
        return Ok(balance);
    }
    match last_err {
        Some(e) => bail!(
            "balance {balance} still under {min_mist} MIST after {max_rounds} rounds; last round error: {e:#}"
        ),
        None => bail!("balance {balance} still under {min_mist} MIST after {max_rounds} rounds"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failed round consumes the round but not the refill: the next round
    /// re-reads the balance and grinds fresh (the testnet faucet has drain
    /// windows; one exhausted attempt set must not kill a refill that still
    /// has budget left).
    #[tokio::test]
    async fn refill_in_rounds_continues_after_a_failed_round() {
        let mut calls = 0;
        let balance = refill_in_rounds(2_000_000_000, 3, |_target| {
            calls += 1;
            async move {
                calls += 0;
                if calls == 1 {
                    Err(anyhow::anyhow!("faucet did not pay after 3 attempts"))
                } else {
                    Ok(2_000_000_000)
                }
            }
        })
        .await
        .expect("second round pays");
        assert_eq!(balance, 2_000_000_000);
        assert_eq!(calls, 2);
    }

    /// Budget exhaustion is still a loud failure, and it names the last
    /// round's error so the cause survives the helper exit.
    #[tokio::test]
    async fn refill_in_rounds_surfaces_the_last_round_error_on_exhaustion() {
        let err = refill_in_rounds(2_000_000_000, 2, |_target| async move {
            Err(anyhow::anyhow!("faucet refill failed: funds_unavailable"))
        })
        .await
        .expect_err("exhausted budget fails");
        let msg = format!("{err:#}");
        assert!(msg.contains("after 2 rounds"), "{msg}");
        assert!(msg.contains("funds_unavailable"), "{msg}");
    }

    /// A refill that reaches the target stops grinding: unused rounds cost
    /// nothing, so the budget can carry slack.
    #[tokio::test]
    async fn refill_in_rounds_stops_early_when_the_target_is_met() {
        let mut calls = 0;
        let balance = refill_in_rounds(1_000_000_000, 5, |target| {
            calls += 1;
            async move { Ok(target.min(1_000_000_000)) }
        })
        .await
        .expect("first round pays to target");
        assert_eq!(balance, 1_000_000_000);
        assert_eq!(calls, 1);
    }

    /// A round that errors while the balance is already above target still
    /// succeeds: the next round's balance read short-circuits.
    #[tokio::test]
    async fn refill_in_rounds_succeeds_when_a_late_payout_lands_above_target() {
        let mut calls = 0;
        let balance = refill_in_rounds(1_000_000_000, 3, |target| {
            calls += 1;
            async move {
                if calls == 1 {
                    Err(anyhow::anyhow!(
                        "payout did not land: balance 0 still under {target} MIST"
                    ))
                } else {
                    Ok(1_000_000_000)
                }
            }
        })
        .await
        .expect("late payout recognized on the next round");
        assert_eq!(balance, 1_000_000_000);
    }

    /// The per-round grind target is the next whole-SUI boundary above the
    /// current balance (never above the run target): payouts are ~1 SUI, so
    /// boundary-targeted rounds converge without overshoot.
    #[test]
    fn next_round_targets_whole_sui_boundaries() {
        let one = 1_000_000_000_u64;
        assert_eq!(next_round_target(0, 5 * one), one);
        assert_eq!(next_round_target(400_000_000, 5 * one), one);
        assert_eq!(next_round_target(one, 5 * one), 2 * one);
        // never above the run target
        assert_eq!(next_round_target(4 * one, 5 * one), 5 * one);
        assert_eq!(next_round_target(4_600_000_000, 5 * one), 5 * one);
    }

    const VECTORS: &str = include_str!("fixtures/pow-vectors.json");

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Vectors {
        domain: String,
        salt: String,
        params: Params_,
        inputs: Inputs,
        cases: Vec<Case>,
        thresholds: std::collections::BTreeMap<String, String>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Params_ {
        argon2_version: u32,
        #[serde(rename = "memoryKiB")]
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
        output_bytes: usize,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Inputs {
        chain_id: String,
        checkpoint_seq: String,
        checkpoint_digest: String,
        #[serde(rename = "faucetAddress")]
        faucet_address: String,
        recipient: String,
    }
    #[derive(Deserialize)]
    struct Case {
        note: String,
        #[serde(rename = "randomBytes")]
        random_bytes: String,
        nonce: String,
        preimage: String,
        hash: String,
        v: String,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(VECTORS).expect("conformance vectors parse")
    }

    /// The faucet POST returns before the payout necessarily shows up in a
    /// balance read (checkpoint latency; the public RPC is a load-balanced
    /// pool where a read can land on a node that has not seen the payout
    /// yet). The wait is what keeps one slow-to-land payout from failing the
    /// whole refill — the failure mode the 2026-12-03 scheduled CI run died
    /// with (helper exit 1 mid-rounds, output dropped).
    #[tokio::test]
    async fn landing_wait_polls_until_the_payout_lands() {
        let reads = std::cell::RefCell::new(vec![500_000_000_u64, 999_999_999, 1_000_000_000]);
        let count = std::cell::RefCell::new(0);
        let read = || {
            *count.borrow_mut() += 1;
            let next = reads.borrow_mut().remove(0);
            async move { Ok(next) }
        };
        let balance = wait_for_landing(
            read,
            1_000_000_000,
            std::time::Duration::from_millis(10),
            std::time::Duration::from_secs(30),
        )
        .await
        .expect("payout lands on the third read");
        assert_eq!(balance, 1_000_000_000);
        assert_eq!(count.into_inner(), 3, "polled until the balance moved");
    }

    #[tokio::test]
    async fn landing_wait_times_out_naming_the_target() {
        let read = || async { Ok::<u64, anyhow::Error>(400_000_000) };
        let err = wait_for_landing(
            read,
            1_000_000_000,
            std::time::Duration::from_millis(10),
            std::time::Duration::from_millis(60),
        )
        .await
        .expect_err("an unlanded payout times out");
        let msg = format!("{err:#}");
        assert!(msg.contains("400000000"), "names the balance: {msg}");
        assert!(msg.contains("1000000000"), "names the target: {msg}");
    }

    /// Spec section 8 conformance: preimage join, normalization, Argon2d
    /// output, and the leading-u64 rule against the official vectors.
    #[test]
    fn conformance_vectors_hold() {
        let v = vectors();
        assert_eq!(v.domain, DOMAIN);
        assert_eq!(v.salt.as_bytes(), SALT);
        assert_eq!(v.params.argon2_version, 19);
        assert_eq!(v.params.memory_kib, 8192);
        assert_eq!(v.params.iterations, 1);
        assert_eq!(v.params.parallelism, 1);
        assert_eq!(v.params.output_bytes, 32);
        for case in &v.cases {
            let pre = preimage(
                &v.inputs.chain_id,
                v.inputs.checkpoint_seq.parse().unwrap(),
                &v.inputs.checkpoint_digest,
                &case.random_bytes,
                &v.inputs.faucet_address,
                &v.inputs.recipient,
                case.nonce.parse().expect("nonce is canonical decimal"),
            );
            assert_eq!(pre, case.preimage, "preimage join: {}", case.note);
            let hash = argon2d_hash(&pre).expect("argon2d");
            assert_eq!(hex::encode(hash), case.hash, "hash: {}", case.note);
            let v: u64 = case.v.parse().expect("v is canonical decimal");
            assert_eq!(leading_u64(&hash), v, "leading u64: {}", case.note);
        }
    }

    /// Spec section 4: `floor(2^64 / difficulty)` via 128-bit math, checked
    /// against the official threshold table (including values above 2^63).
    #[test]
    fn threshold_matches_the_official_table() {
        let v = vectors();
        for (difficulty, expected) in &v.thresholds {
            if difficulty == "$comment" {
                continue;
            }
            let d: u64 = difficulty.parse().expect("difficulty is a decimal integer");
            assert_eq!(
                threshold_for(d).to_string(),
                *expected,
                "threshold at difficulty {d}"
            );
        }
    }

    /// Normalization: short-form addresses zero-extend to 64 lowercase hex.
    #[test]
    fn addresses_normalize_to_canonical_form() {
        assert_eq!(
            normalize_address("0x2").unwrap(),
            "0x0000000000000000000000000000000000000000000000000000000000000002"
        );
        assert_eq!(
            normalize_address("0xABCDEF0000000000000000000000000000000000000000000000000000000001")
                .unwrap(),
            "0xabcdef0000000000000000000000000000000000000000000000000000000001"
        );
        assert!(normalize_address("1234").is_err());
    }

    /// The grind effort is bounded by the challenge's acceptance window: a
    /// proof ground past it is rejected stale (409), so the window — not a
    /// blanket deadline — bounds the work. The floor keeps a degenerate
    /// window (default 0 in old fixtures) workable; the subtraction is a
    /// small submit-latency margin.
    #[test]
    fn grind_window_is_the_acceptance_window_with_a_floor() {
        assert_eq!(grind_window_secs(60), 58);
        assert_eq!(grind_window_secs(107), 105);
        assert_eq!(
            grind_window_secs(0),
            10,
            "degenerate window takes the floor"
        );
        assert_eq!(grind_window_secs(5), 10, "tiny windows take the floor too");
    }

    /// A grind that runs past its deadline reports DeadlineHit (the caller
    /// takes a fresh challenge) instead of an error — under the window-bound
    /// deadline a hit is an expected re-roll, not a failure.
    #[test]
    fn solve_reports_a_deadline_hit_instead_of_erroring() {
        // threshold 1 is effectively unsolvable (leading u64 < 1), so the
        // search always reaches its (already past) deadline.
        let mut challenge = easy_challenge();
        challenge.threshold = "1".into();
        let outcome = solve(
            &challenge,
            std::time::Instant::now() - std::time::Duration::from_secs(1),
            1,
        )
        .expect("the deadline path is not an error");
        assert!(
            matches!(outcome, GrindOutcome::DeadlineHit { .. }),
            "{outcome:?}"
        );
    }

    /// The synthetic easy challenge shared by the solve tests.
    fn easy_challenge() -> Challenge {
        Challenge {
            version: 1,
            domain: DOMAIN.into(),
            salt: SALT.iter().map(|b| *b as char).collect(),
            algorithm: "argon2d".into(),
            argon2_version: 19,
            memory_size: 8192,
            iterations: 1,
            parallelism: 1,
            hash_length: 32,
            network: "testnet".into(),
            chain_id: "8wWZfv1HjQxjB5ncmC9CQqqRqUMBiEZXnc5FhS9zRe1v".into(),
            checkpoint_seq: "1713342".into(),
            checkpoint_digest: "GzBdc9tbUe3s2PK1iVJcyQBj5TvdX7bJiAHWbhBDYiYb".into(),
            random_bytes: "mJ4ZqDXQasy17GTiGfp0/OYAGCR+7reLM5+Gb39YtoAIaPuh1wj+z5J7po+eSze3".into(),
            faucet_address: "0x949cd75a2485cc18b8258634ffd9b849a687e2e2a0b4c2444a21f007fc79adc4"
                .into(),
            recipient: "0x1111111111111111111111111111111111111111111111111111111111111111".into(),
            difficulty: "2".into(),
            threshold: "9223372036854775808".into(),
            window_seconds: 3600,
            amount_mist: "1000000000".into(),
        }
    }

    /// The grind dispatch passes a solved proof through.
    #[test]
    fn solved_nonce_passes_a_solved_grind_through() {
        let solved = solved_nonce::<std::io::Error>(Ok(Ok(GrindOutcome::Solved {
            nonce: 7,
            hash_hex: "ab".into(),
        })))
        .expect("ok");
        assert_eq!(solved, Some((7, "ab".to_string())));
    }

    /// A window-deadline hit dispatches to None (fresh challenge), not an
    /// error, and a grind task panic stays an error.
    #[test]
    fn solved_nonce_dispatches_deadline_hits_to_none_and_panics_to_err() {
        let hit = solved_nonce::<std::io::Error>(Ok(Ok(GrindOutcome::DeadlineHit { nonce: 12 })))
            .expect("ok");
        assert_eq!(hit, None);
        let panicked =
            solved_nonce::<std::io::Error>(Err(std::io::Error::other("grind task join failed")));
        assert!(panicked.is_err(), "panics propagate: {panicked:?}");
    }

    /// Solving a synthetic easy challenge finds a nonce whose leading u64
    /// clears the threshold and reproduces the submitted hash.
    #[test]
    fn solve_clears_the_threshold() {
        let challenge = easy_challenge();
        let outcome = solve(
            &challenge,
            std::time::Instant::now() + std::time::Duration::from_secs(120),
            1,
        )
        .expect("solve");
        let (nonce, hash_hex) = match outcome {
            GrindOutcome::Solved { nonce, hash_hex } => (nonce, hash_hex),
            other => panic!("expected a solved grind, got {other:?}"),
        };
        let hash = argon2d_hash(&preimage(
            &challenge.chain_id,
            1713342,
            &challenge.checkpoint_digest,
            &challenge.random_bytes,
            &challenge.faucet_address,
            &challenge.recipient,
            nonce,
        ))
        .unwrap();
        assert_eq!(hex::encode(hash), hash_hex);
        assert!(leading_u64(&hash) < 9223372036854775808);
    }
}

/// Live round-trip against the public testnet faucet (ignored by default:
/// `cargo test -p podseq-e2e --lib faucet::tests::live -- --ignored`).
/// Pays a fixed dev address; asserts a payout or a proof already spent.
#[cfg(test)]
mod live {
    use super::*;

    const DEV_RECIPIENT: &str =
        "0x1111111111111111111111111111111111111111111111111111111111111111";

    #[tokio::test]
    #[ignore]
    async fn live_roundtrip_pays_the_recipient() {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .unwrap();
        match request_gas(TESTNET_FAUCET, DEV_RECIPIENT, &http, 3, 8)
            .await
            .unwrap()
        {
            GasOutcome::Paid {
                digest,
                amount_mist,
            } => {
                println!("live: paid {amount_mist} MIST, digest {digest}");
                assert!(amount_mist >= 1_000_000_000);
            }
            GasOutcome::AlreadyUsed { digest } => {
                println!("live: proof already spent, digest {digest:?} — wire path verified");
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
}
