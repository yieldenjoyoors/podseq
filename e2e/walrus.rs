//! Self-hosted Walrus publisher for the full-stack e2e.
//!
//! The DA leg posts block batches to a Walrus publisher and reads them back
//! through an aggregator. The public testnet daemons are run by Mysten Labs
//! and their WAL wallets drain between operator refills, which fails every
//! POST with `500 could not find WAL coins` — not something a retry can ride
//! out. This module brings our own `walrus daemon` (combined
//! aggregator + publisher) up inside the compose stack, funded from the
//! faucet-PoW-refillable SUI: faucet SUI covers gas, and our own
//! exchange-swap PTB exchanges SUI 1:1 for testnet WAL at the official
//! exchange.
//!
//! Why not `walrus get-wal`: the testnet faucet pays into the address
//! BALANCE (the accumulator gas model — `sui client gas` lists a single
//! "address balance" entry, no coin objects), and the walrus client's gas
//! selection enumerates coin objects only. Live-probed 2026-11-26 with a
//! 20-SUI balance wallet: `get-wal` fails with `could not find SUI coins
//! with sufficient balance`. The swap is therefore our own PTB:
//! `SplitCoins(Gas)` materializes a SUI coin from the balance, and
//! `wal_exchange::exchange_all_for_wal` consumes it — the same exchange
//! contract get-wal drives.
//!
//! The same enumeration binds the daemon itself: its startup sub-wallet
//! top-up (`Refiller::send_sui`/`send_wal` in walrus-service) runs
//! synchronously before the daemon serves anything and its transaction
//! builder selects gas via `select_coins` — coin objects only, on the same
//! balance-model main wallet. So the funding PTB also splits spare
//! self-coins (transferred back to the sender): one coin object per top-up
//! PTB, since gas payment consumes the objects it selects. The compose
//! service aligns `--gas-refill-amount` with `--sub-wallets-min-balance` so
//! a single top-up reaches the minimum; after the two startup PTBs the main
//! wallet is balance-only again, which a short-lived e2e run never refills.
//!
//! Cost shape that sizes the funding: Walrus bills the encoded size of a blob
//! (about 4.5x the original plus a fixed 64 MB of metadata per blob). The e2e
//! stores with `epochs = 3` — blobs need to outlive the run plus a walrus
//! day-epoch boundary, because a blob expires at the beginning of its end
//! epoch and `epochs = 1` put every run one daily boundary away from losing
//! its blobs — instead of the production default of 53 epochs. Current
//! testnet pricing (live probed 2026-11-26 via `walrus info`) puts a store's
//! metadata at 0.0003 WAL per epoch, so the funding target is sized to the
//! daemon's refill schedule with a standing main-wallet reserve (3 WAL
//! against a 1 WAL refill), not to a per-blob estimate.
//!
//! The store leg also depends on walrus testnet's own health: storage nodes
//! process registration events asynchronously and a node-lag window rejects
//! every store with `the blob has not been registered or has already
//! expired` for minutes (docs.wal.app troubleshooting; hit by the 2026-12-11
//! scheduled run, where the blob's registration was later verified on-chain
//! via `walrus blob-status` while every store had been rejected). The DA
//! publisher retries forever and the harness's first settlement wait is
//! budgeted to outlast such a window (see `podseq_e2e::SETTLE_FIRST_WAIT`).

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use base64::Engine as _;
use sui_crypto::ed25519::Ed25519PrivateKey;
use sui_crypto::SuiSigner;
use sui_rpc::proto::sui::rpc::v2::ExecuteTransactionRequest;
use sui_rpc::Client as RpcClient;
use sui_sdk_types::Address;
use sui_sdk_types::Identifier;
use sui_transaction_builder::{Function, ObjectInput, TransactionBuilder};

use crate::run_budget::operator_run_budget_mist;

/// Walrus client image carrying the full `walrus` binary (daemon, get-wal).
/// The floating `testnet` tag tracks the release Walrus validates against the
/// current testnet protocol, the same posture as the pinned-then-pulled Reth
/// image: an old client build fails against a bumped protocol.
pub const WALRUS_IMAGE: &str = "mysten/walrus-service:testnet";

/// Port the daemon binds inside the container.
const DAEMON_PORT: u16 = 9000;

/// One faucet PoW payout is ~1 SUI; requests are budgeted in whole payouts.
const ONE_SUI_MIST: u64 = 1_000_000_000;

/// The testnet SUI→WAL exchange: the deployed `wal_exchange` package and the
/// shared `Exchange` object it serves. Pinned because the swap is our own
/// PTB (`append_exchange_swap`); the committed client-config fixture lists
/// the same exchange objects the `get-wal` path rotates through.
const WAL_EXCHANGE_PACKAGE: Address = Address::new([
    0x82, 0x59, 0x38, 0x28, 0xed, 0x3f, 0xcb, 0x8c, 0x6a, 0x23, 0x5e, 0xac, 0x9a, 0xbd, 0x0a, 0xdb,
    0xe9, 0xc5, 0xf9, 0xbb, 0xff, 0xa9, 0xb1, 0xe7, 0xa4, 0x5c, 0xdd, 0x88, 0x44, 0x81, 0xef, 0x9f,
]);

/// The testnet WAL coin type, same deployment generation as
/// [`WAL_EXCHANGE_PACKAGE`] (read off the daemon's own refill logs and the
/// live balance probe). Pinned because the funding phase reports the WAL
/// balance through [`wal_balance`] after the swap.
const WAL_COIN_TYPE: &str =
    "0x8270feb7375eee355e64fdb69c50abb6b5f9393a722883c1cf45f8e26048810a::wal::WAL";
const WAL_EXCHANGE_OBJECT: Address = Address::new([
    0x19, 0x82, 0x51, 0x21, 0xc5, 0x20, 0x80, 0xbb, 0x10, 0x73, 0x66, 0x22, 0x31, 0xcf, 0xea, 0x5c,
    0x0e, 0x4d, 0x90, 0x5f, 0xd1, 0x3e, 0x95, 0xf2, 0x1e, 0x9a, 0x01, 0x8f, 0x2e, 0xf4, 0x18, 0x62,
]);

/// Per-transaction wait for checkpoint inclusion (the swap must land before
/// the daemon starts serving stores).
const TX_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// Canonical testnet client config published by Walrus. Fetched at bring-up so
/// system-object moves are picked up; the committed fixture is the fallback.
const CLIENT_CONFIG_URL: &str = "https://docs.wal.app/setup/client_config_testnet.yaml";

/// The committed fallback copy of the testnet client config.
const CLIENT_CONFIG_FIXTURE: &str = include_str!("fixtures/walrus_client_config_testnet.yaml");

/// Funding targets for the daemon wallet, in the wallet's own smallest units
/// (MIST for SUI, FROST for WAL — 1 token = 1e9 units).
pub struct FundingTargets {
    /// SUI kept on the main wallet as balance: gas for our own funding PTBs.
    /// Daemon refills do NOT come from this — they spend the materialized
    /// coin objects below.
    pub sui_floor_mist: u64,
    /// WAL converted for blob storage spends.
    pub wal_target_frost: u64,
    /// Coin objects the funding PTB splits from the balance and transfers
    /// back to the sender, so the daemon's synchronous startup top-up finds
    /// gas: the walrus transaction builder selects coin objects only, and
    /// gas payment consumes the objects it selects — one per top-up PTB
    /// (send_sui, then send_wal).
    pub materialized_coins: u32,
    /// Balance of each materialized coin: above the 2-SUI refill amount
    /// plus gas, so one top-up PTB reaches the sub-wallet minimum.
    pub materialized_coin_mist: u64,
}

impl FundingTargets {
    /// Covers the run's blob stores plus a standing reserve on the main
    /// wallet ABOVE the daemon's `--wal-refill-amount` (1 WAL, the compose
    /// service): the 2026-12-11 run moved the entire 2 WAL holding into the
    /// sub-wallet at init, leaving the main wallet empty, and the 1s-periodic
    /// refiller then logged `could not find WAL coins` every second for the
    /// whole run — an error storm that drowned every other signal in the
    /// compose logs. Sized 2026-11-26 from live testnet pricing: `walrus
    /// info` prices a store's metadata at 0.0003 WAL per epoch (the 64 MB
    /// metadata floor dominates), so a run's ~30 stores at 3 epochs cost
    /// well under 0.1 WAL and the third WAL is pure refill headroom.
    pub fn defaults() -> Self {
        Self {
            sui_floor_mist: 1_000_000_000,
            wal_target_frost: 3_000_000_000,
            materialized_coins: 2,
            materialized_coin_mist: 3_000_000_000,
        }
    }
}

/// The wallet's whole funding target: the floor plus the WAL conversion plus
/// the materialized top-up coins. One faucet budget covers all three — the
/// conversion spends SUI, and the coins are split from the same balance.
pub fn total_target_mist(targets: &FundingTargets) -> u64 {
    targets
        .sui_floor_mist
        .saturating_add(targets.wal_target_frost)
        .saturating_add(
            u64::from(targets.materialized_coins).saturating_mul(targets.materialized_coin_mist),
        )
}

/// Faucet requests needed to fund a wallet holding `sui_balance_mist` up to
/// the targets: the WAL conversion spends SUI, so one faucet budget covers
/// floor, WAL, and materialized coins together. Each payout is ~1 SUI.
pub fn faucet_requests_needed(sui_balance_mist: u64, targets: &FundingTargets) -> u32 {
    let deficit = total_target_mist(targets).saturating_sub(sui_balance_mist);
    deficit.div_ceil(ONE_SUI_MIST) as u32
}

/// Slack rounds on top of the faucet-request minimum. The testnet faucet has
/// drain/overload windows (public operators refill between outages), and a
/// round whose attempt set exhausts against one consumes budget without
/// paying — the exact zero-margin failure the 2026-12-08 scheduled run hit
/// (630 s of grinding, exit 1, budget spent to the round). Unused slack
/// costs nothing: the refill loop stops as soon as the balance reaches the
/// target. Sized for the observed windows: a run starting near 10 SUI needs
/// ~14 rounds, and the 2026-12-23/24 runs saw windows eat 3+ consecutive
/// rounds — two slack rounds left the floor unmet and died at the drill's
/// staging transfer; six rides out a whole drain window.
pub const REFILL_SLACK_ROUNDS: u32 = 6;

/// The refill round budget: the theoretical minimum plus slack, applied only
/// when there is a deficit at all (a funded wallet still refills in zero
/// rounds — the harness skips the helper entirely).
pub fn refill_rounds_needed(sui_balance_mist: u64, targets: &FundingTargets) -> u32 {
    let needed = faucet_requests_needed(sui_balance_mist, targets);
    if needed == 0 {
        0
    } else {
        needed + REFILL_SLACK_ROUNDS
    }
}

/// The `sui.keystore` JSON a fresh wallet key serializes to: a one-entry
/// array of base64(flag || key), flag 0x00 for ed25519. This is the
/// `FileBasedKeystore` format the walrus binary reads from `SUI_CONFIG_DIR`.
/// Takes the raw 32-byte scalar so the caller holds both representations;
/// `Ed25519PrivateKey::new(scalar)` is exactly what `generate` constructs.
pub fn keystore_json(key_bytes: &[u8; 32]) -> String {
    let mut bytes = vec![0u8];
    bytes.extend_from_slice(key_bytes);
    let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
    format!("[\"{encoded}\"]")
}

/// Domain separator prepended to every run-wallet derivation label, so a
/// derivation input can never collide across versions or purposes.
const RUN_KEY_DOMAIN: &[u8] = b"podseq-e2e/run-key/v1";

/// The derivation label of the walrus daemon's main wallet.
pub const WALRUS_WALLET_LABEL: &[u8] = b"walrus-daemon-wallet";

/// The derivation label of the rotation drill's staged key.
pub const STAGED_ROTATION_KEY_LABEL: &[u8] = b"staged-rotation-key";

/// Derives a deterministic child scalar from the funded operator key under
/// `label`.
///
/// RFC 8032 ed25519 signatures are deterministic in (key, message): the
/// signature over the label is a secret-bound, label-separated 64-byte
/// string. `Ed25519PrivateKey` exposes no raw-scalar accessor, so the
/// signature is the extractable image of the secret here — blake2b256 over
/// the domain separator, the label, and that signature is the child scalar.
/// The child is as secret as the parent, re-derives identically every run
/// (that stability is what lets the run wallets' balances carry across runs),
/// and different labels never collide. Testnet/e2e-only custody.
#[must_use]
pub fn derive_run_wallet_scalar(operator: &Ed25519PrivateKey, label: &[u8]) -> [u8; 32] {
    use sui_crypto::Signer;
    let signature =
        <Ed25519PrivateKey as Signer<sui_sdk_types::Ed25519Signature>>::try_sign(operator, label)
            .expect("deterministic ed25519 signature over a fixed label");
    let mut hasher = sui_sdk_types::hash::Hasher::new();
    hasher.update(RUN_KEY_DOMAIN);
    hasher.update(label);
    hasher.update(signature.as_bytes());
    hasher.finalize().into_inner()
}

/// Generates the daemon's main wallet into `workdir/walrus/sui_config/` and
/// returns the keystore path with the wallet's Sui address.
///
/// The wallet key is DERIVED from the run's funded operator key (deterministic
/// child, see [`derive_run_wallet_scalar`]), so the wallet address is the same
/// every run: its leftover SUI, its materialized gas coins, and its WAL
/// balance all carry across runs instead of dying with the run's tempdir
/// (the per-run random wallet cost the funded key a full 10 SUI target every
/// run). This is e2e/testnet-only custody: the child is as secret as the
/// parent, and neither ever holds mainnet value.
pub fn prepare_wallet(workdir: &Path, operator: &Ed25519PrivateKey) -> Result<(PathBuf, String)> {
    let scalar = derive_run_wallet_scalar(operator, WALRUS_WALLET_LABEL);
    let key = Ed25519PrivateKey::new(scalar);
    let address = key.public_key().derive_address().to_string();

    let sui_config_dir = walrus_dir(workdir).join("sui_config");
    std::fs::create_dir_all(&sui_config_dir)?;
    let keystore = sui_config_dir.join("sui.keystore");
    std::fs::write(&keystore, keystore_json(&scalar))?;
    // The daemon's Sui `WalletContext` loads the wallet config from
    // `SUI_CONFIG_DIR`; a bare keystore makes the container exit "could not
    // find a valid wallet config file" before readiness.
    let config = wallet_config(CONTAINER_SUI_CONFIG_DIR, &address);
    std::fs::write(sui_config_dir.join("client.yaml"), config)?;

    // The daemon creates sub-wallets under this directory at startup.
    std::fs::create_dir_all(walrus_dir(workdir).join("sub-wallets"))?;
    Ok((keystore, address))
}

/// The daemon container's `SUI_CONFIG_DIR`; the wallet config's keystore
/// path names it because the file is written on the host and read inside
/// the container.
pub const CONTAINER_SUI_CONFIG_DIR: &str = "/walrus/sui_config";

/// The Sui wallet config (`WalletContext` schema, as `sui client` writes it)
/// pointing at the container keystore path and activating the wallet address.
fn wallet_config(container_config_dir: &str, address: &str) -> String {
    format!(
        "keystore:
  File: {container_config_dir}/sui.keystore
envs:
  - alias: testnet
    rpc: \"https://fullnode.testnet.sui.io:443\"
    ws: ~
active_env: testnet
active_address: \"{address}\"
"
    )
}

/// The workdir directory holding the daemon wallet, client config, and
/// sub-wallets; bind-mounted into the compose services.
pub fn walrus_dir(workdir: &Path) -> PathBuf {
    workdir.join("walrus")
}

/// Writes the daemon's client config into the workdir. Split from the fetch
/// so the write path is testable without the network.
fn write_client_config(workdir: &Path, content: &str) -> Result<PathBuf> {
    let path = walrus_dir(workdir).join("client.yaml");
    std::fs::create_dir_all(walrus_dir(workdir))?;
    std::fs::write(&path, content)?;
    Ok(path)
}

/// Writes the daemon's client config into the workdir, preferring a fresh
/// fetch of the canonical testnet config and falling back to the committed
/// fixture when the docs site is unreachable. Every source is passed through
/// [`with_daemon_wallet_config`] before landing on disk: the walrus binary
/// resolves its wallet from this file, not from `SUI_CONFIG_DIR`.
pub async fn ensure_client_config(workdir: &Path, http: &reqwest::Client) -> Result<PathBuf> {
    let fetched = async {
        let resp = http
            .get(CLIENT_CONFIG_URL)
            .timeout(std::time::Duration::from_secs(20))
            .send()
            .await
            .ok()?;
        let text = resp.error_for_status().ok()?.text().await.ok()?;
        Some(text)
    };
    let fetched = fetched.await;
    // The fallback silently changes which walrus system objects the daemon
    // talks to, so the source is part of the run's visible record: a store
    // storm against a fixture-configured daemon must be diagnosable from the
    // harness log alone.
    let source = config_source_label(fetched.as_deref());
    println!("e2e: walrus client config source: {source}");
    let content = match fetched {
        Some(text) if text.contains("system_object") => text,
        // Network hiccup or a docs-side format change: the committed copy is
        // the stable fallback.
        _ => CLIENT_CONFIG_FIXTURE.to_string(),
    };
    write_client_config(workdir, &with_daemon_wallet_config(&content))
}

/// Which copy of the client config landed: the fetched canonical one, or the
/// committed fixture fallback. `Some` content that lacks `system_object`
/// counts as the fallback (the caller discards it the same way) — the label
/// must describe the content that will actually be written.
fn config_source_label(fetched: Option<&str>) -> &'static str {
    match fetched {
        Some(text) if text.contains("system_object") => "fetched canonical",
        _ => "committed fixture",
    }
}

/// Points the client config's `wallet_config` at the daemon's Sui wallet
/// config ([`CONTAINER_SUI_CONFIG_DIR`]/`client.yaml`), which
/// [`prepare_wallet`] writes into the mounted directory. The walrus binary's
/// own wallet discovery (`./sui_config.yaml` relative to its working
/// directory, then the system-wide `~/.sui/sui_config/client.yaml`) never
/// consults `SUI_CONFIG_DIR`, so a container whose client config names no
/// wallet exits "could not find a valid wallet config file" before readiness
/// — the 2026-12-05 compose-up failure on image 1.61.0, with the wallet
/// config sitting in the mount the whole time.
///
/// Handles every shape the config arrives in: no `wallet_config` key (the
/// canonical testnet config and the committed fixture today), the
/// docs-template block with the path commented out (duplicate mapping keys
/// are a serde_yaml error, so the key is filled in, never re-added), an
/// existing `path` pointing elsewhere, and the inline `wallet_config: <path>`
/// string form from the publisher guide. An `active_address` override inside
/// an existing block is dropped: it would redirect the daemon away from the
/// funded address `prepare_wallet` activates. Idempotent — applying it twice
/// yields the same bytes as once.
pub fn with_daemon_wallet_config(content: &str) -> String {
    let wallet_path = format!("{CONTAINER_SUI_CONFIG_DIR}/client.yaml");
    let wallet_entry = format!("wallet_config:\n  path: {wallet_path}\n");
    let mut out: Vec<&str> = Vec::new();
    let mut in_block = false;
    let mut injected = false;
    for line in content.lines() {
        let top_level = !line.starts_with([' ', '\t']);
        let blank_or_comment = line.trim().is_empty() || line.trim_start().starts_with('#');
        if !injected && line.starts_with("wallet_config:") {
            let inline = line["wallet_config:".len()..].trim();
            out.extend(wallet_entry.trim_end().split('\n'));
            injected = true;
            // A bare-string inline value (`wallet_config: /path`) has no
            // continuation; only a `null`/absent value opens a block whose
            // entries follow.
            in_block = inline.is_empty() || inline == "~";
            continue;
        }
        if in_block && top_level && !blank_or_comment {
            in_block = false;
        }
        // Inside an existing block our path stands and any address override
        // goes; commented template lines are kept as-is.
        if in_block && !blank_or_comment {
            let trimmed = line.trim_start();
            if trimmed.starts_with("path:") || trimmed.starts_with("active_address:") {
                continue;
            }
        }
        out.push(line);
    }
    if !injected {
        if let Some(last) = out.last() {
            if !last.is_empty() {
                out.push("");
            }
        }
        out.extend(wallet_entry.trim_end().split('\n'));
    }
    let mut result = out.join("\n");
    result.push('\n');
    result
}

/// The compose `walrus` service: one daemon serving both the publisher write
/// path and the aggregator read path on the same port. Sub-wallet knobs are
/// tuned down from the defaults so refills move small amounts and a
/// faucet-sized main wallet lasts the run. The WAL refill stays strictly
/// below the funding target ([`FundingTargets::defaults`]) so the main
/// wallet keeps a standing reserve — the 2026-12-11 storm refilled the
/// whole holding into the sub-wallet and then errored every second.
pub fn daemon_service(walrus_port: u16) -> String {
    format!(
        r#"  walrus:
    image: {WALRUS_IMAGE}
    pull_policy: always
    entrypoint: /opt/walrus/bin/walrus
    command:
      - --config
      - /walrus/client.yaml
      - daemon
      - --bind-address
      - 0.0.0.0:{DAEMON_PORT}
      - --sub-wallets-dir
      - /walrus/sub-wallets
      - --n-clients
      - "1"
      - --sub-wallets-min-balance
      - "1000000000"
      - --wal-refill-amount
      - "1000000000"
      - --gas-refill-amount
      - "2000000000"
    environment:
      SUI_CONFIG_DIR: {container_sui_config_dir}
      RUST_LOG: info
    ports:
      - "{walrus_port}:{DAEMON_PORT}"
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:{DAEMON_PORT}/v1/api"]
      interval: 10s
      timeout: 5s
      retries: 30
      start_period: 60s
    volumes:
      - ./walrus/sui_config:/walrus/sui_config:z
      - ./walrus/client.yaml:/walrus/client.yaml:ro,z
      - ./walrus/sub-wallets:/walrus/sub-wallets:z
    restart: "no"
"#,
        container_sui_config_dir = CONTAINER_SUI_CONFIG_DIR,
    )
}

/// Appends the SUI→WAL swap commands to `builder`: `SplitCoins` from the Gas
/// input (the balance-model wallet holds no coin objects, so the coin must be
/// materialized from the balance) followed by
/// `wal_exchange::exchange_all_for_wal`. The `self_coin_mists` amounts are
/// split in the same PTB and transferred back to the sender untouched — they
/// leave standing Coin objects the daemon's startup top-up selects as gas.
/// The exchange transfers the WAL to the sender; the builder injects the
/// `TxContext` argument from the function signature.
pub fn append_exchange_swap(
    builder: &mut TransactionBuilder,
    sender: Address,
    amount_mist: u64,
    self_coin_mists: &[u64],
) {
    let exchange_arg = builder.object(ObjectInput::shared(WAL_EXCHANGE_OBJECT, 1, true));
    // One amount → one split coin; `split_coins` returns one argument per
    // amount, in order: the self-coins first, the swap coin last.
    let mut amounts: Vec<u64> = self_coin_mists.to_vec();
    amounts.push(amount_mist);
    let amount_args: Vec<_> = amounts.iter().map(|a| builder.pure(a)).collect();
    let gas = builder.gas();
    let coins = builder.split_coins(gas, amount_args);
    let swap_coin = coins
        .last()
        .copied()
        .expect("one amount per coin, at least the swap");
    let self_coins = &coins[..coins.len() - 1];
    // The exchange hands the WAL back as the call's return value; it must be
    // consumed (transferred to the sender) or simulation rejects the PTB with
    // unused-result-without-drop.
    let wal = builder.move_call(
        Function::new(
            WAL_EXCHANGE_PACKAGE,
            Identifier::new("wal_exchange").expect("static name"),
            Identifier::new("exchange_all_for_wal").expect("static name"),
        ),
        vec![exchange_arg, swap_coin],
    );
    let mut transferred: Vec<_> = self_coins.to_vec();
    transferred.push(wal);
    let recipient = builder.pure(&sender);
    builder.transfer_objects(transferred, recipient);
}

/// The keystore entry whose key derives `address` — a keystore may hold
/// several entries and the funding flow must swap from the FUNDED wallet,
/// not whatever entry happens to sort first.
pub fn wallet_key_for(keystore_path: &Path, address: &Address) -> Result<Ed25519PrivateKey> {
    let raw = std::fs::read_to_string(keystore_path)
        .with_context(|| format!("reading {}", keystore_path.display()))?;
    let entries: Vec<String> =
        serde_json::from_str(&raw).context("parsing the keystore JSON array")?;
    entries
        .iter()
        .filter_map(|entry| podseq_sui::parse_signer_key(entry).ok())
        .find(|key| &key.public_key().derive_address() == address)
        .context("no keystore entry derives the wallet address")
}

/// Builds, signs, and executes the SUI→WAL swap for the wallet behind `key`,
/// waiting for checkpoint inclusion. `self_coin_mists` are materialized as
/// standing coin objects on the sender (see `append_exchange_swap`).
///
/// # Errors
///
/// Rpc/build/signature errors; an on-chain abort arrives as an execution
/// error.
pub async fn swap_sui_for_wal(
    rpc_url: &str,
    key: &Ed25519PrivateKey,
    amount_mist: u64,
    self_coin_mists: &[u64],
) -> Result<()> {
    let sender = key.public_key().derive_address();
    let mut rpc = RpcClient::new(rpc_url)
        .map_err(|e| anyhow::anyhow!("rpc client: {e}"))
        .context("building the rpc client")?;
    let mut builder = TransactionBuilder::new();
    builder.set_sender(sender);
    append_exchange_swap(&mut builder, sender, amount_mist, self_coin_mists);
    let tx = builder
        .build(&mut rpc)
        .await
        .context("building the swap PTB")?;
    let digest = tx.digest().to_string();
    let signature = key.sign_transaction(&tx).context("signing the swap PTB")?;
    rpc.execute_transaction_and_wait_for_checkpoint(
        ExecuteTransactionRequest::new(tx.into()).with_signatures(vec![signature.into()]),
        TX_WAIT,
    )
    .await
    .with_context(|| format!("executing the swap PTB {digest}"))?;
    Ok(())
}

/// The `podseq.toml` `[walrus]` section of the e2e stack: both URLs point at the
/// in-stack daemon, and blobs store for 3 epochs — the run needs blobs to
/// outlive the run plus the walrus day-epoch boundary class (a blob expires
/// at the BEGINNING of its end epoch, so `epochs = 1` left nothing between
/// the store and the next daily boundary), not the production default of 53.
/// At 0.0003 WAL per store-epoch the third epoch costs a rounding error.
pub fn e2e_walrus_config() -> &'static str {
    r#"[walrus]
# The in-stack daemon pays storage from its own faucet-funded wallet, so the
# e2e stores for 3 epochs — blobs need to outlive the run plus a walrus
# day-epoch boundary (a blob expires at the beginning of its end epoch, so
# epochs = 1 put every run one boundary away from losing its blobs) —
# instead of the production default of 53.
publisher_url = "http://walrus:9000"
aggregator_url = "http://walrus:9000"
epochs = 3
"#
}

/// SUI the operator key may move to the walrus wallet: never more than the
/// wallet's deficit (the faucet covers whatever the transfer leaves), and
/// never past the operator's own run course — the node's deploy + settle
/// spend rides the same balance.
#[must_use]
pub fn operator_transfer_amount(
    operator_balance_mist: u64,
    wallet_deficit_mist: u64,
    operator_reserve_mist: u64,
) -> u64 {
    operator_balance_mist
        .saturating_sub(operator_reserve_mist)
        .min(wallet_deficit_mist)
}

/// Appends a plain SUI transfer to `builder`: `SplitCoins` from the Gas input
/// (balance-model wallets hold no coin objects) followed by `TransferObjects`
/// moving the split coin to `recipient`. Leftover balance stays on the sender.
pub fn append_sui_transfer(builder: &mut TransactionBuilder, recipient: Address, amount_mist: u64) {
    let amount = builder.pure(&amount_mist);
    let gas = builder.gas();
    let coins = builder.split_coins(gas, vec![amount]);
    let to = builder.pure(&recipient);
    builder.transfer_objects(coins, to);
}

/// Appends the daemon gas-coin materialization to `builder`: `SplitCoins`
/// from the Gas input splitting `self_coin_mists` values, followed by
/// `TransferObjects` moving every split coin back to `recipient` (the wallet
/// itself). The daemon's synchronous startup top-ups select COIN objects
/// only (`select_coins`), gas payment consumes what it selects, and when the
/// WAL target already carries over there is no swap to materialize them as a
/// side effect — this PTB replaces that side effect.
pub fn append_self_coin_materialization(
    builder: &mut TransactionBuilder,
    recipient: Address,
    self_coin_mists: &[u64],
) {
    let amounts: Vec<_> = self_coin_mists.iter().map(|m| builder.pure(m)).collect();
    let gas = builder.gas();
    let coins = builder.split_coins(gas, amounts);
    let to = builder.pure(&recipient);
    builder.transfer_objects(coins, to);
}

/// Materializes the daemon's gas coins on the wallet behind `key`: builds,
/// signs, and executes the self-coin split, waiting for checkpoint inclusion
/// and requiring a successful execution status. Companion of
/// [`swap_sui_for_wal`] for the runs whose WAL target needs no swap.
///
/// # Errors
///
/// Rpc/build/signature errors; an on-chain abort arrives as an execution
/// error.
pub async fn materialize_self_coins(
    rpc_url: &str,
    key: &Ed25519PrivateKey,
    self_coin_mists: &[u64],
) -> Result<()> {
    let sender = key.public_key().derive_address();
    let mut rpc = RpcClient::new(rpc_url)
        .map_err(|e| anyhow::anyhow!("rpc client: {e}"))
        .context("building the rpc client")?;
    let mut builder = TransactionBuilder::new();
    builder.set_sender(sender);
    append_self_coin_materialization(&mut builder, sender, self_coin_mists);
    let tx = builder
        .build(&mut rpc)
        .await
        .context("building the coin materialization PTB")?;
    let digest = tx.digest().to_string();
    let signature = key
        .sign_transaction(&tx)
        .context("signing the coin materialization PTB")?;
    let response = rpc
        .execute_transaction_and_wait_for_checkpoint(
            ExecuteTransactionRequest::new(tx.into()).with_signatures(vec![signature.into()]),
            TX_WAIT,
        )
        .await
        .with_context(|| format!("executing the coin materialization PTB {digest}"))?;
    ensure_executed(response.into_inner(), &digest)?;
    println!(
        "e2e: materialized {} daemon gas coin(s) on the walrus wallet",
        self_coin_mists.len()
    );
    Ok(())
}

/// Builds, signs, and executes a SUI transfer from the operator key to
/// `recipient`, waiting for checkpoint inclusion. This is how the run moves
/// the walrus wallet's funding from the persisted operator key without
/// touching the faucet (the 2026-12-18 scheduled run died mid-run when a
/// faucet drain window starved the fresh wallet's refill).
///
/// # Errors
///
/// Rpc/build/signature errors; an on-chain abort arrives as an execution
/// error.
pub async fn transfer_sui_from_operator(
    rpc_url: &str,
    key: &Ed25519PrivateKey,
    recipient: Address,
    amount_mist: u64,
) -> Result<()> {
    /// Explicit per-PTB gas budget. Left unset, the SDK's accumulator-form
    /// build reserves a ~4.67 SUI phantom gas budget against the sender's
    /// ADDRESS balance (owned Coin objects excluded — the faucet credits the
    /// balance ledger, so mid-run there are no discrete coins to pin), which
    /// fails whole-SUI-tight: the 2026-12-21 staging leg reserved 6.67 SUI
    /// for a 2 SUI transfer and found 6.66 SUI. The pin keeps this
    /// transfer's reservation at amount + 0.1 SUI.
    const TX_GAS_BUDGET_MIST: u64 = 100_000_000;
    const TX_GAS_PRICE: u64 = 1_000;

    let sender = key.public_key().derive_address();
    let mut rpc = RpcClient::new(rpc_url)
        .map_err(|e| anyhow::anyhow!("rpc client: {e}"))
        .context("building the rpc client")?;

    let mut builder = TransactionBuilder::new();
    builder.set_sender(sender);
    builder.set_gas_budget(TX_GAS_BUDGET_MIST);
    builder.set_gas_price(TX_GAS_PRICE);
    append_sui_transfer(&mut builder, recipient, amount_mist);
    let tx = builder
        .build(&mut rpc)
        .await
        .context("building the operator transfer PTB")?;
    let digest = tx.digest().to_string();
    let signature = key
        .sign_transaction(&tx)
        .context("signing the transfer PTB")?;
    let response = rpc
        .execute_transaction_and_wait_for_checkpoint(
            ExecuteTransactionRequest::new(tx.into()).with_signatures(vec![signature.into()]),
            TX_WAIT,
        )
        .await
        .with_context(|| format!("executing the operator transfer PTB {digest}"))?;
    // Checkpoint inclusion is not execution: the SDK helper returns Ok for a
    // response that never carries a successful status, and a failed-or-phantom
    // transfer otherwise reads as funded downstream (the 2026-12-23 scheduled
    // run "funded" a staged key that never landed and the rotation drill
    // burned its deadline on the empty key).
    ensure_executed(response.into_inner(), &digest)?;
    println!("e2e: transfer {digest} executed");
    Ok(())
}

/// Requires the response to carry a successful execution status. Inclusion in
/// a checkpoint alone proves nothing: a failed execution lands in a checkpoint
/// too, and a response without effects proves nothing at all.
fn ensure_executed(
    response: sui_rpc::proto::sui::rpc::v2::ExecuteTransactionResponse,
    digest: &str,
) -> Result<()> {
    let status = response.transaction().effects().status();
    if status.success() {
        return Ok(());
    }
    let detail = status.error().description();
    if detail.is_empty() {
        bail!("transfer {digest} has no successful execution status");
    }
    bail!("transfer {digest} failed on chain: {detail}");
}

/// The SUI amount to swap for WAL: the WAL deficit (target minus what the
/// wallet already carries), capped at what the balance offers above the gas
/// floor. `None` when there is nothing to swap — the WAL target already met
/// (a reused deterministic wallet carries its WAL across runs; swapping again
/// would strand surplus WAL the daemon's 1 WAL refill never drains) or a
/// balance too drained to swap from.
fn swap_amount(balance_mist: u64, current_wal_frost: u64, targets: &FundingTargets) -> Option<u64> {
    let wal_deficit = targets.wal_target_frost.saturating_sub(current_wal_frost);
    if wal_deficit == 0 {
        return None;
    }
    let available = balance_mist.saturating_sub(targets.sui_floor_mist);
    let swap = available.min(wal_deficit);
    (swap > 0).then_some(swap)
}

/// Funds the daemon wallet for a run. First the operator key transfers the
/// deficit toward the targets in one PTB — the funded key is a repo secret
/// whose balance carries across runs, so this needs no faucet on the
/// critical path (a faucet drain window stranded a fresh wallet 7 of 10 SUI
/// short through 12 refill rounds and killed the 2026-12-18 scheduled run).
/// Any remainder still goes through the release-profile faucet helper (the
/// PoW grind must outrun the checkpoint freshness window), then the WAL
/// exchange runs through our own swap PTB — see the module docs for why
/// `walrus get-wal` cannot spend a faucet-funded balance.
pub async fn fund_wallet(
    wallet_address: &str,
    keystore_path: &Path,
    rpc_url: &str,
    faucet_url: &str,
    evidence_dir: Option<&Path>,
    operator_key: Option<&str>,
) -> Result<()> {
    let targets = FundingTargets::defaults();
    let before = podseq_sui::settlement::sui_balance(rpc_url, wallet_address)
        .await
        .context("checking the walrus wallet SUI balance")?;
    fund_from_operator(rpc_url, operator_key, wallet_address, before, &targets).await;
    // Re-read AFTER the operator transfer: a fresh CI wallet holds nothing,
    // so deciding the refill from the pre-transfer read over-grinds the
    // faucet for a deficit the transfer just closed (and the 2026-11-27
    // failure showed the swap must see the post-funding balance too).
    let mut balance = podseq_sui::settlement::sui_balance(rpc_url, wallet_address)
        .await
        .context("re-reading the walrus wallet SUI balance after the funding")?;
    let rounds = refill_rounds_needed(balance, &targets);
    if rounds > 0 {
        refill_wallet(
            rpc_url,
            faucet_url,
            wallet_address,
            total_target_mist(&targets),
            rounds as usize,
            evidence_dir,
        )
        .await?;
        // Re-read AFTER the refill: the swap must spend the post-refill
        // balance — deciding from the stale pre-refill read refuses a wallet
        // the refill just funded (the 2026-11-27 CI failure).
        balance = podseq_sui::settlement::sui_balance(rpc_url, wallet_address)
            .await
            .context("re-reading the walrus wallet SUI balance after the refill")?;
    }
    let key = wallet_key_for(
        keystore_path,
        &wallet_address.parse().context("parsing wallet address")?,
    )?;
    let self_coins = vec![targets.materialized_coin_mist; targets.materialized_coins as usize];
    let wal_before = wal_balance(rpc_url, wallet_address)
        .await
        .context("checking the walrus wallet WAL balance")?;
    let wal_deficit = targets.wal_target_frost.saturating_sub(wal_before);
    if wal_deficit == 0 {
        // The WAL target carries over from previous runs on the
        // deterministic wallet — but the daemon's startup top-ups still need
        // gas COINS, which the swap would have materialized as a side
        // effect. Split fresh self-coins instead.
        materialize_self_coins(rpc_url, &key, &self_coins)
            .await
            .context("materializing the daemon gas coins")?;
    } else {
        let swap = swap_amount(balance, wal_before, &targets)
            .context("balance leaves nothing above the gas floor to swap for WAL")?;
        swap_sui_for_wal(rpc_url, &key, swap, &self_coins)
            .await
            .context("swapping SUI for WAL")?;
    }
    // Report the post-swap WAL balance: the 2026-12-11 run swapped 2 WAL and
    // the store leg still failed, and the harness log had no line saying the
    // WAL was ever there — diagnosing it took on-chain probes.
    let wal = wal_balance(rpc_url, wallet_address).await?;
    println!("{}", wal_balance_line(wal, targets.wal_target_frost));
    Ok(())
}

/// Moves the wallet's deficit toward the targets from the operator key: one
/// transfer PTB, capped so the operator keeps its own run course. A missing,
/// unparseable, or drained operator (or a failed transfer) only logs — the
/// faucet fallback covers the deficit the way runs always have.
async fn fund_from_operator(
    rpc_url: &str,
    operator_key: Option<&str>,
    wallet_address: &str,
    wallet_balance_mist: u64,
    targets: &FundingTargets,
) {
    let Some(key_str) = operator_key else {
        return;
    };
    let Ok(operator) = podseq_sui::parse_signer_key(key_str) else {
        eprintln!("e2e: operator key unparseable; walrus funding goes through the faucet");
        return;
    };
    let operator_address = operator.public_key().derive_address().to_string();
    let operator_balance = match podseq_sui::settlement::sui_balance(rpc_url, &operator_address)
        .await
        .context("checking the operator SUI balance")
    {
        Ok(balance) => balance,
        Err(e) => {
            eprintln!(
                "e2e: operator balance unreadable ({e:#}); walrus funding goes through the faucet"
            );
            return;
        }
    };
    let deficit = total_target_mist(targets).saturating_sub(wallet_balance_mist);
    let amount = operator_transfer_amount(operator_balance, deficit, operator_run_budget_mist());
    if amount == 0 {
        println!(
            "e2e: operator at {operator_balance} MIST carries no walrus surplus; faucet covers the deficit"
        );
        return;
    }
    let recipient = match wallet_address.parse::<Address>() {
        Ok(address) => address,
        Err(e) => {
            eprintln!("e2e: walrus wallet address unparseable ({e}); faucet covers the deficit");
            return;
        }
    };
    match transfer_sui_from_operator(rpc_url, &operator, recipient, amount).await {
        Ok(()) => println!(
            "e2e: operator transferred {amount} MIST to the walrus wallet (operator now under its own course + reserve)"
        ),
        Err(e) => {
            eprintln!("e2e: operator transfer failed ({e:#}); walrus funding goes through the faucet");
        }
    }
}

/// The WAL balance of `owner` in FROST (1 WAL = 1e9 FROST), 0 when the wallet
/// holds none. Live path: reads the gRPC balance list like
/// `podseq_sui::settlement::sui_balance`, filtered to the WAL coin type.
async fn wal_balance(rpc_url: &str, owner: &str) -> Result<u64> {
    use futures::StreamExt;

    let rpc = sui_rpc::Client::new(rpc_url).context("building the rpc client")?;
    let mut request = sui_rpc::proto::sui::rpc::v2::ListBalancesRequest::default();
    request.owner = Some(owner.to_string());
    let stream = rpc.list_balances(request);
    futures::pin_mut!(stream);
    while let Some(item) = stream.next().await {
        let balance = item.context("listing balances")?;
        if balance.coin_type.as_deref() == Some(WAL_COIN_TYPE) {
            return Ok(balance.balance.unwrap_or(0));
        }
    }
    Ok(0)
}

/// The single funding log line for the post-swap WAL balance: names the
/// balance, the unit, and the target so a drained swap is visible in the
/// harness log without on-chain probes.
fn wal_balance_line(balance_frost: u64, target_frost: u64) -> String {
    format!(
        "e2e: walrus wallet WAL balance = {balance_frost} FROST after the swap (target {target_frost})"
    )
}

/// Refills `recipient` to `target_mist` through the release-profile helper,
/// one faucet payout per round (each PoW grind must run release-fast to beat
/// the checkpoint freshness window, which a debug-profile test binary cannot).
/// The helper's captured stdout/stderr go to `faucet-refill-output.txt` in
/// `evidence_dir` on success AND failure — the per-round lines are the record
/// of where a slow funding window went, which CI could never see before.
async fn refill_wallet(
    rpc_url: &str,
    faucet_url: &str,
    recipient: &str,
    target_mist: u64,
    max_rounds: usize,
    evidence_dir: Option<&Path>,
) -> Result<()> {
    let helper = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/release/faucet-refill");
    if !helper.exists() {
        bail!(
            "the walrus wallet needs {target_mist} MIST and the release refill \
             helper is missing at {}; build it with \
             `cargo build --release -p podseq-e2e --bin faucet-refill`",
            helper.display()
        );
    }
    refill_wallet_with(
        &helper,
        rpc_url,
        faucet_url,
        recipient,
        target_mist,
        max_rounds,
        evidence_dir,
    )
    .await
}

/// The failure message for a failed refill run: the status plus a bounded
/// stderr tail (5 lines). The phase-error annotation truncates silently
/// mid-line on large messages, so the full streams live in the evidence file
/// and only the tail rides the error.
fn refill_failure_message(status: &str, stdout: &str, stderr: &str) -> String {
    fn nonempty_lines(s: &str) -> Vec<&str> {
        s.lines().filter(|l| !l.trim().is_empty()).collect()
    }
    let mut msg = format!("faucet refill helper failed: {status}");
    let tail = nonempty_lines(stderr);
    let (label, tail) = if tail.is_empty() {
        ("stdout tail", nonempty_lines(stdout))
    } else {
        ("stderr tail", tail)
    };
    if tail.is_empty() {
        return msg;
    }
    let start = tail.len().saturating_sub(5);
    // Workflow commands drop everything after the first newline, so the tail
    // rides one line; the full streams stay in the evidence file.
    msg.push_str(&format!("; {label}: "));
    msg.push_str(&tail[start..].join("; "));
    msg
}

/// Runs `helper` with the refill arguments, capturing both streams. `output()`
/// pipes stdout/stderr regardless of any `Stdio` set on the command — the
/// 2026-12-03 CI runs set `inherit` here and the buffers were silently
/// dropped, so the funding phase ran blind for up to 39 minutes.
async fn refill_wallet_with(
    helper: &Path,
    rpc_url: &str,
    faucet_url: &str,
    recipient: &str,
    target_mist: u64,
    max_rounds: usize,
    evidence_dir: Option<&Path>,
) -> Result<()> {
    let output = tokio::process::Command::new(helper)
        .args(["--rpc", rpc_url])
        .args(["--faucet", faucet_url])
        .args(["--recipient", recipient])
        .args(["--min-mist", &target_mist.to_string()])
        .args(["--max-rounds", &max_rounds.to_string()])
        .output()
        .await
        .context("running the faucet refill helper for the walrus wallet")?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    if let Some(dir) = evidence_dir {
        let report = format!(
            "exit code: {}\n--- stdout ---\n{}\n--- stderr ---\n{}",
            output.status.code().unwrap_or(-1),
            stdout.trim_end(),
            stderr.trim_end(),
        );
        // Best-effort: evidence must never mask the run's own outcome.
        let _ = crate::write_evidence(dir, "faucet-refill-output.txt", &report);
    }
    if !output.status.success() {
        anyhow::bail!(refill_failure_message(
            &output.status.to_string(),
            &stdout,
            &stderr
        ));
    }
    Ok(())
}

/// Waits for the in-stack Walrus daemon to answer HTTP. Any response counts
/// as ready (the healthcheck already gates podseq on the API being served);
/// connection refused means the daemon is still starting.
pub async fn wait_for_daemon(url: &str) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(300);
    loop {
        if client.get(format!("{url}/v1/api")).send().await.is_ok() {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            bail!("timeout waiting for the walrus daemon at {url}");
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sui_rpc::proto::sui::rpc::v2::{
        ExecuteTransactionResponse, ExecutionStatus, TransactionEffects,
    };

    fn response_with_success(success: bool, description: &str) -> ExecuteTransactionResponse {
        let mut response = ExecuteTransactionResponse::default();
        let mut tx = sui_rpc::proto::sui::rpc::v2::ExecutedTransaction::default();
        let mut effects = TransactionEffects::default();
        let mut status = ExecutionStatus::default();
        status.success = Some(success);
        if !description.is_empty() {
            let mut error = sui_rpc::proto::sui::rpc::v2::ExecutionError::default();
            error.description = Some(description.to_string());
            status.error = Some(error);
        }
        effects.status = Some(status);
        tx.effects = Some(effects);
        response.transaction = Some(tx);
        response
    }

    #[test]
    fn ensure_executed_accepts_a_successful_transfer() {
        let response = response_with_success(true, "");
        ensure_executed(response, "DIGEST1").expect("success passes");
    }

    #[test]
    fn ensure_executed_rejects_a_failed_transfer_with_its_digest() {
        let response = response_with_success(false, "MoveAbort in command 0");
        let err = ensure_executed(response, "DIGEST2").expect_err("failure is an error");
        assert!(format!("{err:#}").contains("DIGEST2"), "names the digest");
        assert!(
            format!("{err:#}").contains("MoveAbort in command 0"),
            "carries the status description"
        );
    }

    #[test]
    fn ensure_executed_rejects_an_effects_less_response_as_phantom() {
        // A response without effects (a node that answers inclusion without
        // execution data) must read as a failure, never as funded.
        let response = ExecuteTransactionResponse::default();
        let err = ensure_executed(response, "DIGEST3").expect_err("no effects is an error");
        assert!(format!("{err:#}").contains("DIGEST3"), "names the digest");
    }

    fn test_operator() -> Ed25519PrivateKey {
        Ed25519PrivateKey::new([0x42; 32])
    }

    #[test]
    fn derived_run_scalars_are_stable_and_label_separated() {
        let operator = test_operator();
        // Same operator + label re-derives identically — that stability is
        // what makes the run wallets' balances carry across runs instead of
        // dying with each run's tempdir.
        let first = derive_run_wallet_scalar(&operator, WALRUS_WALLET_LABEL);
        let second = derive_run_wallet_scalar(&operator, WALRUS_WALLET_LABEL);
        assert_eq!(first, second, "the derivation is deterministic");

        // Different labels land on different keys, so the walrus wallet and
        // the staged rotation key never share a secret.
        let staged = derive_run_wallet_scalar(&operator, STAGED_ROTATION_KEY_LABEL);
        assert_ne!(first, staged, "labels separate the derived keys");

        // The child is not the parent: its address differs from the
        // operator's.
        let child_address = Ed25519PrivateKey::new(first).public_key().derive_address();
        assert_ne!(
            operator.public_key().derive_address(),
            child_address,
            "child is not the parent"
        );
    }

    #[test]
    fn derived_run_scalars_separate_even_an_empty_label() {
        let operator = test_operator();
        let empty = derive_run_wallet_scalar(&operator, b"");
        let named = derive_run_wallet_scalar(&operator, WALRUS_WALLET_LABEL);
        assert_ne!(empty, named, "the domain separator separates labels");
    }

    #[test]
    fn prepare_wallet_derives_the_same_wallet_from_the_same_operator() {
        let operator = test_operator();
        let a = tempfile::tempdir().expect("tempdir");
        let b = tempfile::tempdir().expect("tempdir");
        let (keystore_a, address_a) = prepare_wallet(a.path(), &operator).expect("wallet a");
        let (keystore_b, address_b) = prepare_wallet(b.path(), &operator).expect("wallet b");
        assert_eq!(address_a, address_b, "the wallet address is stable");
        // Both keystores parse back to the same address.
        for keystore in [&keystore_a, &keystore_b] {
            let raw = std::fs::read_to_string(keystore).expect("keystore written");
            let parsed: Vec<String> = serde_json::from_str(&raw).expect("valid JSON array");
            let key = podseq_sui::parse_signer_key(&parsed[0]).expect("parses as flag+key");
            assert_eq!(
                key.public_key().derive_address().to_string(),
                address_a,
                "the written keystore derives the returned address"
            );
        }
    }

    #[test]
    fn prepare_wallet_and_the_staged_label_derive_different_addresses() {
        // The staged rotation key's label must not collide with the walrus
        // wallet's: two wallets derived from one operator hold separate
        // secrets (and separate on-chain balances).
        let operator = test_operator();
        let workdir = tempfile::tempdir().expect("tempdir");
        let (_, wallet_address) = prepare_wallet(workdir.path(), &operator).expect("wallet");
        let staged = Ed25519PrivateKey::new(derive_run_wallet_scalar(
            &operator,
            STAGED_ROTATION_KEY_LABEL,
        ));
        assert_ne!(
            wallet_address,
            staged.public_key().derive_address().to_string(),
            "wallet and staged key derive different addresses"
        );
    }

    #[test]
    fn refill_failure_message_keeps_the_stderr_tail_short() {
        // The phase-error annotation truncates silently mid-line when the
        // message carries large output, so the message carries the STATUS and
        // a bounded stderr tail; the full streams live in the evidence file.
        let stderr: String = (1..=20)
            .map(|i| format!("line {i:02}: some refill detail\n"))
            .collect();
        let msg = refill_failure_message("exit status: 1", "partial stdout\n", &stderr);
        assert!(msg.contains("exit status: 1"), "status first: {msg}");
        assert!(msg.contains("line 20"), "the LAST line survives: {msg}");
        assert!(
            !msg.contains("line 01"),
            "the head is tail-truncated away: {msg}"
        );
        // Workflow-command annotations drop everything after the first
        // newline, so the message is single-line by contract (the 2026-12-08
        // funding failure carried its cause in the dropped tail).
        assert!(
            !msg.contains('\n'),
            "annotation messages are single-line: {msg}"
        );
    }

    #[test]
    fn refill_failure_message_without_stderr_still_names_the_status() {
        let msg = refill_failure_message("exit status: 1", "", "");
        assert!(msg.contains("exit status: 1"), "status: {msg}");
    }

    /// The refill budget carries slack over the theoretical minimum: the
    /// faucet has drain/overload windows, and a round consumed by an
    /// exhausted attempt set must not fail a refill that one more round
    /// would land. Unused slack costs nothing (the loop stops at target).
    #[test]
    fn refill_rounds_needed_carries_slack_over_the_minimum() {
        let targets = FundingTargets::defaults();
        let empty = refill_rounds_needed(0, &targets);
        assert_eq!(
            empty as u64,
            u64::from(faucet_requests_needed(0, &targets) + REFILL_SLACK_ROUNDS),
            "slack rides on the faucet-request minimum"
        );
        assert_eq!(
            refill_rounds_needed(total_target_mist(&targets), &targets),
            0,
            "a funded wallet refills in zero rounds"
        );
    }

    #[tokio::test]
    async fn refill_wallet_with_writes_the_helper_output_to_evidence() {
        // /bin/echo ignores unknown flags and exits 0: its output is the
        // stand-in for the helper's per-round progress lines, and the run is
        // a SUCCESS — the evidence file is the record of where the wall-clock
        // went, which is exactly what the 39-minute silent funding window in
        // CI lacked.
        let root =
            std::env::temp_dir().join(format!("podseq-e2e-refill-ok-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        refill_wallet_with(
            Path::new("/bin/echo"),
            "https://rpc.example",
            "https://faucet.example",
            "0x1234",
            1_000_000_000,
            9,
            Some(&root),
        )
        .await
        .expect("echo succeeds");

        let evidence =
            std::fs::read_to_string(root.join("faucet-refill-output.txt")).expect("evidence");
        assert!(evidence.contains("exit code: 0"), "status: {evidence}");
        assert!(evidence.contains("--rpc"), "the helper output: {evidence}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn refill_wallet_with_reports_a_failing_helper_with_its_output() {
        let root =
            std::env::temp_dir().join(format!("podseq-e2e-refill-fail-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let helper = root.join("fake-helper.sh");
        std::fs::write(&helper, "#!/bin/sh\necho boom >&2\nexit 1\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();

        let err = refill_wallet_with(
            &helper,
            "https://rpc.example",
            "https://faucet.example",
            "0x1234",
            1_000_000_000,
            9,
            Some(&root),
        )
        .await
        .expect_err("a failing helper fails the refill");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("boom"),
            "the stderr tail in the message: {msg}"
        );

        let evidence =
            std::fs::read_to_string(root.join("faucet-refill-output.txt")).expect("evidence");
        assert!(
            evidence.contains("boom"),
            "stderr in the evidence: {evidence}"
        );
        assert!(
            evidence.contains("exit code: 1"),
            "status in the evidence: {evidence}"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn fresh_wallet_needs_the_full_budget() {
        let targets = FundingTargets::defaults();
        // 1 SUI floor + 3 WAL target + 2 materialized 3-SUI gas coins, one
        // payout per round. The third WAL is the standing reserve that keeps
        // the main wallet out of the daemon refiller's error storm.
        assert_eq!(faucet_requests_needed(0, &targets), 10);
    }

    #[test]
    fn targets_materialize_one_gas_coin_per_daemon_topup() {
        // The daemon's startup top-up is two PTBs (send_sui, then send_wal)
        // signed by the main wallet, and gas payment CONSUMES coin objects:
        // one materialized coin per PTB, each above the 2-SUI refill amount
        // plus gas, or `select_coins` finds nothing on the balance-model
        // wallet and the daemon dies before readiness.
        let targets = FundingTargets::defaults();
        assert_eq!(targets.materialized_coins, 2);
        assert_eq!(targets.materialized_coin_mist, 3_000_000_000);
        assert_eq!(targets.sui_floor_mist, 1_000_000_000);
    }

    /// The operator transfer never pushes the funded key below its own run
    /// course, and never exceeds the wallet's deficit: the faucet fallback
    /// covers whatever the transfer leaves.
    #[test]
    fn operator_transfer_amount_caps_at_reserve_and_deficit() {
        const RESERVE: u64 = 6_000_000_000;
        // Full deficit affordable: min(10, 16 - 6).
        assert_eq!(
            operator_transfer_amount(16_000_000_000, 10_000_000_000, RESERVE),
            10_000_000_000
        );
        // Operator surplus below the deficit: min(10, 8 - 6).
        assert_eq!(
            operator_transfer_amount(8_000_000_000, 10_000_000_000, RESERVE),
            2_000_000_000
        );
        // Operator at its own course: nothing moves, the faucet covers it.
        assert_eq!(
            operator_transfer_amount(6_000_000_000, 10_000_000_000, RESERVE),
            0
        );
        // Drained operator: nothing moves.
        assert_eq!(
            operator_transfer_amount(1_000_000_000, 10_000_000_000, RESERVE),
            0
        );
        // Deficit smaller than the surplus: only the deficit moves.
        assert_eq!(
            operator_transfer_amount(16_000_000_000, 3_000_000_000, RESERVE),
            3_000_000_000
        );
    }

    #[test]
    fn transfer_ptb_splits_gas_and_moves_the_coin_to_the_recipient() {
        let sender = Address::new([0x11; 32]);
        let recipient = Address::new([0x12; 32]);

        let mut builder = TransactionBuilder::new();
        builder.set_sender(sender);
        // Offline build: pin the gas input so `try_build` never touches the
        // network (same posture as the swap-shape test).
        builder.add_gas_objects(vec![sui_transaction_builder::ObjectInput::owned(
            Address::new([0x13; 32]),
            1,
            sui_sdk_types::Digest::new([0x14; 32]),
        )]);
        builder.set_gas_budget(50_000_000);
        builder.set_gas_price(1_000);
        append_sui_transfer(&mut builder, recipient, 4_000_000_000);

        let tx = builder.try_build().expect("offline build");
        assert_eq!(tx.sender, sender);

        let sui_sdk_types::ProgrammableTransaction { commands, .. } = match &tx.kind {
            sui_sdk_types::TransactionKind::ProgrammableTransaction(p) => p,
            other => panic!("expected a programmable transaction, got {other:?}"),
        };
        assert_eq!(commands.len(), 2, "SplitCoins + TransferObjects");

        let sui_sdk_types::SplitCoins { coin, amounts } = match &commands[0] {
            sui_sdk_types::Command::SplitCoins(c) => c,
            other => panic!("expected SplitCoins first, got {other:?}"),
        };
        assert_eq!(*coin, sui_sdk_types::Argument::Gas);
        assert_eq!(amounts, &[sui_sdk_types::Argument::Input(0)]);

        let transfer = match &commands[1] {
            sui_sdk_types::Command::TransferObjects(t) => t,
            other => panic!("expected TransferObjects second, got {other:?}"),
        };
        assert_eq!(
            transfer.objects,
            &[sui_sdk_types::Argument::NestedResult(0, 0)],
            "the transfer moves the split coin"
        );
        assert_eq!(
            transfer.address,
            sui_sdk_types::Argument::Input(1),
            "the recipient is the pure address input"
        );
    }

    #[test]
    fn materialization_ptb_splits_self_coins_to_the_sender() {
        // A reused deterministic wallet carries no WAL deficit on most runs,
        // so the swap (which materialized the daemon's gas coins as a side
        // effect) never runs — this PTB keeps the daemon's two startup
        // top-ups spendable with freshly split self-coins instead.
        let sender = Address::new([0x21; 32]);

        let mut builder = TransactionBuilder::new();
        builder.set_sender(sender);
        builder.add_gas_objects(vec![sui_transaction_builder::ObjectInput::owned(
            Address::new([0x22; 32]),
            1,
            sui_sdk_types::Digest::new([0x23; 32]),
        )]);
        builder.set_gas_budget(50_000_000);
        builder.set_gas_price(1_000);
        append_self_coin_materialization(&mut builder, sender, &[3_000_000_000, 3_000_000_000]);

        let tx = builder.try_build().expect("offline build");
        assert_eq!(tx.sender, sender);

        let sui_sdk_types::ProgrammableTransaction { commands, .. } = match &tx.kind {
            sui_sdk_types::TransactionKind::ProgrammableTransaction(p) => p,
            other => panic!("expected a programmable transaction, got {other:?}"),
        };
        assert_eq!(commands.len(), 2, "SplitCoins + TransferObjects");

        let sui_sdk_types::SplitCoins { coin, amounts } = match &commands[0] {
            sui_sdk_types::Command::SplitCoins(c) => c,
            other => panic!("expected SplitCoins first, got {other:?}"),
        };
        assert_eq!(*coin, sui_sdk_types::Argument::Gas);
        // The builder dedupes identical pure values into one input — the
        // production call splits two equal-value coins, and SplitCoins takes
        // the amounts list positionally, so [Input(0), Input(0)] is two coins
        // of the same value, exactly what the daemon's top-ups need.
        assert_eq!(
            amounts,
            &[
                sui_sdk_types::Argument::Input(0),
                sui_sdk_types::Argument::Input(0)
            ],
            "one amount entry per materialized coin (deduped inputs for equal values)"
        );

        let transfer = match &commands[1] {
            sui_sdk_types::Command::TransferObjects(t) => t,
            other => panic!("expected TransferObjects second, got {other:?}"),
        };
        assert_eq!(
            transfer.objects,
            &[
                sui_sdk_types::Argument::NestedResult(0, 0),
                sui_sdk_types::Argument::NestedResult(0, 1)
            ],
            "the transfer moves every split coin"
        );
        assert_eq!(
            transfer.address,
            sui_sdk_types::Argument::Input(1),
            "the coins return to the sender (the deduped amounts occupy one input)"
        );
    }

    #[test]
    fn swap_ptb_splits_balance_gas_and_exchanges_for_wal() {
        let sender = Address::new([0x07; 32]);

        let mut builder = TransactionBuilder::new();
        builder.set_sender(sender);
        // Offline build: pin the gas input so `try_build` never touches the
        // network; the live build resolves gas from the address balance (the
        // accumulator model pays from the balance, no coin objects exist).
        builder.add_gas_objects(vec![sui_transaction_builder::ObjectInput::owned(
            Address::new([0x08; 32]),
            1,
            sui_sdk_types::Digest::new([0x09; 32]),
        )]);
        builder.set_gas_budget(50_000_000);
        builder.set_gas_price(1_000);
        append_exchange_swap(&mut builder, sender, 1_000_000_000, &[2_000_000_000; 2]);

        let tx = builder.try_build().expect("offline build");
        assert_eq!(tx.sender, sender);

        let sui_sdk_types::ProgrammableTransaction { commands, .. } = match &tx.kind {
            sui_sdk_types::TransactionKind::ProgrammableTransaction(p) => p,
            other => panic!("expected a programmable transaction, got {other:?}"),
        };
        assert_eq!(commands.len(), 3, "SplitCoins + MoveCall + TransferObjects");

        let sui_sdk_types::SplitCoins { coin, amounts } = match &commands[0] {
            sui_sdk_types::Command::SplitCoins(c) => c,
            other => panic!("expected SplitCoins first, got {other:?}"),
        };
        assert_eq!(*coin, sui_sdk_types::Argument::Gas);
        // Inputs register in call order, and the builder value-dedupes pure
        // inputs, so the two equal self-coins share Input(1) and the swap
        // amount is Input(2). SplitCoins splits once per referenced amount.
        assert_eq!(
            amounts,
            &[
                sui_sdk_types::Argument::Input(1),
                sui_sdk_types::Argument::Input(1),
                sui_sdk_types::Argument::Input(2)
            ]
        );

        let call = match &commands[1] {
            sui_sdk_types::Command::MoveCall(c) => c,
            other => panic!("expected MoveCall second, got {other:?}"),
        };
        assert_eq!(
            call.package.to_string(),
            "0x82593828ed3fcb8c6a235eac9abd0adbe9c5f9bbffa9b1e7a45cdd884481ef9f"
        );
        assert_eq!(call.module.as_str(), "wal_exchange");
        assert_eq!(call.function.as_str(), "exchange_all_for_wal");
        // The exchange object is the first input; the LAST split coin (the
        // swap amount) moves by value; the TxContext argument is injected by
        // the builder.
        assert_eq!(call.arguments.len(), 2, "exchange object + swap coin");
        assert_eq!(
            call.arguments[1],
            sui_sdk_types::Argument::NestedResult(0, 2),
            "the swap spends the last split coin"
        );

        let transfer = match &commands[2] {
            sui_sdk_types::Command::TransferObjects(t) => t,
            other => panic!("expected TransferObjects third, got {other:?}"),
        };
        // The two materialized self-coins and the WAL coin the exchange
        // returns all move back to the sender: the self-coins are what the
        // daemon's startup top-up selects as gas.
        assert_eq!(
            transfer.objects,
            &[
                sui_sdk_types::Argument::NestedResult(0, 0),
                sui_sdk_types::Argument::NestedResult(0, 1),
                sui_sdk_types::Argument::Result(1),
            ]
        );
        assert_eq!(transfer.address, sui_sdk_types::Argument::Input(3));
    }

    #[test]
    fn wallet_key_for_picks_the_entry_matching_the_address() {
        let root =
            std::env::temp_dir().join(format!("podseq-e2e-walletkey2-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let mut first = [0u8; 32];
        let mut second = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut first);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut second);
        let keystore = root.join("sui.keystore");
        // `keystore_json` serializes a ONE-entry array; splice the two quoted
        // entries into one multi-entry keystore file.
        let (a, b) = (keystore_json(&first), keystore_json(&second));
        let (a, b) = (
            a.trim().trim_matches(|c| c == '[' || c == ']'),
            b.trim().trim_matches(|c| c == '[' || c == ']'),
        );
        std::fs::write(&keystore, format!("[{a}, {b}]")).unwrap();

        let want = Ed25519PrivateKey::new(second);
        let address = want.public_key().derive_address();
        let key = wallet_key_for(&keystore, &address).expect("picking the funded entry");
        assert_eq!(key.public_key().derive_address(), address);
        let foreign = sui_sdk_types::Address::new([0xff; 32]);
        assert!(
            wallet_key_for(&keystore, &foreign).is_err(),
            "an address with no entry has no key"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn funded_wallet_needs_no_requests() {
        let targets = FundingTargets::defaults();
        let funded = total_target_mist(&targets);
        assert_eq!(faucet_requests_needed(funded, &targets), 0);
    }

    #[test]
    fn one_mist_short_still_needs_one_request() {
        let targets = FundingTargets::defaults();
        let funded = total_target_mist(&targets) - 1;
        assert_eq!(faucet_requests_needed(funded, &targets), 1);
    }

    #[test]
    fn overfunded_wallet_saturates_at_zero() {
        let targets = FundingTargets::defaults();
        assert_eq!(faucet_requests_needed(u64::MAX, &targets), 0);
    }

    #[test]
    fn keystore_json_is_flag_prefixed_base64() {
        let scalar = [0x2Au8; 32];
        let json = keystore_json(&scalar);
        let parsed: Vec<String> = serde_json::from_str(&json).expect("valid JSON array");
        assert_eq!(parsed.len(), 1);
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&parsed[0])
            .expect("valid base64");
        assert_eq!(raw[0], 0u8, "ed25519 flag byte");
        assert_eq!(&raw[1..], &scalar[..], "key bytes follow the flag");
    }

    #[test]
    fn keystore_json_parses_as_a_sui_signer_key() {
        // The wallet file must round-trip through the same parser podseq uses
        // for signer keys, so the daemon wallet is inspectable with the
        // existing tooling.
        let scalar = [0x5Eu8; 32];
        let key = Ed25519PrivateKey::new(scalar);
        let expected_address = key.public_key().derive_address().to_string();
        let json = keystore_json(&scalar);
        let parsed: Vec<String> = serde_json::from_str(&json).expect("valid JSON array");
        let key2 = podseq_sui::parse_signer_key(&parsed[0]).expect("parses as flag+key");
        assert_eq!(
            key2.public_key().derive_address().to_string(),
            expected_address,
            "the keystore entry derives the wallet address"
        );
    }

    #[test]
    fn daemon_service_runs_the_combined_daemon() {
        let svc = daemon_service(19335);
        assert!(svc.contains(WALRUS_IMAGE), "image: {svc}");
        assert!(svc.contains("daemon"), "daemon subcommand: {svc}");
        assert!(svc.contains("0.0.0.0:9000"), "bind address: {svc}");
        assert!(
            svc.contains("SUI_CONFIG_DIR: /walrus/sui_config"),
            "wallet dir env pinned to the container dir the wallet config \
             names: {svc}"
        );
        assert!(svc.contains("/walrus/sub-wallets"), "sub-wallets: {svc}");
        assert!(svc.contains("19335:9000"), "host port mapping: {svc}");
        assert!(svc.contains("/v1/api"), "healthcheck path: {svc}");
    }

    #[test]
    fn prepare_wallet_writes_the_daemon_wallet_config() {
        // The daemon's Sui `WalletContext` needs the wallet config
        // (`client.yaml`) in `SUI_CONFIG_DIR` — a bare `sui.keystore` makes
        // the container exit "could not find a valid wallet config file"
        // (the 2026-12-03 CI bring-up failure). The config names the
        // CONTAINER keystore path, because the file is written on the host
        // and read inside the daemon container.
        let root =
            std::env::temp_dir().join(format!("podseq-e2e-walletcfg-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let (keystore, address) =
            prepare_wallet(&root, &test_operator()).expect("wallet generated");

        let config = std::fs::read_to_string(walrus_dir(&root).join("sui_config/client.yaml"))
            .expect("wallet config written");
        assert!(
            config.contains(&format!("File: {CONTAINER_SUI_CONFIG_DIR}/sui.keystore")),
            "config names the container keystore path: {config}"
        );
        assert!(
            config.contains("rpc: \"https://fullnode.testnet.sui.io:443\""),
            "config pins the testnet env: {config}"
        );
        assert!(
            config.contains("active_env: testnet"),
            "config activates the testnet env: {config}"
        );
        assert!(
            config.contains(&format!("active_address: \"{address}\"")),
            "config activates the wallet's own address: {config}"
        );
        assert!(keystore.ends_with("sui.keystore"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn wallet_config_parses_with_the_sui_cli_schema() {
        // The written config must be the `WalletContext` schema the Sui CLI
        // itself writes (keystore enum, env list, active picks) — validated
        // live against `sui client` (2026-12-04). This pins the field shapes.
        let scalar = [0x37u8; 32];
        let key = Ed25519PrivateKey::new(scalar);
        let address = key.public_key().derive_address().to_string();
        let config = wallet_config(CONTAINER_SUI_CONFIG_DIR, &address);
        assert!(
            config.starts_with("keystore:"),
            "no doc marker needed: {config}"
        );
        assert!(
            config.matches("alias: testnet").count() == 1,
            "one env entry: {config}"
        );
    }

    #[test]
    fn daemon_service_tunes_sub_wallet_refills_down() {
        let svc = daemon_service(19335);
        assert!(svc.contains("--n-clients"), "single client: {svc}");
        assert!(
            svc.contains("--sub-wallets-min-balance"),
            "min balance: {svc}"
        );
        assert!(svc.contains("--wal-refill-amount"), "wal refill: {svc}");
        // The 0.5-SUI default strands the sub-wallet under the 2-SUI min
        // balance, so the 1s-periodic refiller hammers failed top-ups every
        // second; one aligned gas transfer reaches min in a single shot.
        assert!(svc.contains("--gas-refill-amount"), "gas refill: {svc}");
        // The WAL refill and min balance sit at 1 WAL, strictly below the
        // funding target, so the init top-up leaves a standing reserve on the
        // main wallet instead of draining it into the sub-wallet (the
        // 2026-12-11 every-second refill-error storm).
        assert!(
            svc.contains("--wal-refill-amount\n      - \"1000000000\""),
            "1 WAL refill pinned: {svc}"
        );
        assert!(
            svc.contains("--sub-wallets-min-balance\n      - \"1000000000\""),
            "1 WAL min balance pinned: {svc}"
        );
    }

    #[test]
    fn swap_amount_swaps_only_the_wal_deficit_and_refuses_a_drained_balance() {
        let targets = FundingTargets::defaults();
        // Fresh wallet (no WAL yet): swap the WAL target, keep the gas floor.
        assert_eq!(
            swap_amount(total_target_mist(&targets), 0, &targets),
            Some(3_000_000_000)
        );
        // A reused deterministic wallet carrying its WAL from previous runs
        // swaps only the store spend, not another full target — the surplus
        // would strand in WAL the daemon's 1 WAL refill can never drain.
        assert_eq!(
            swap_amount(total_target_mist(&targets), 2_900_000_000, &targets),
            Some(100_000_000)
        );
        // WAL target already met: nothing to swap (the caller then only
        // materializes the daemon's gas coins).
        assert_eq!(
            swap_amount(total_target_mist(&targets), 3_000_000_000, &targets),
            None
        );
        assert_eq!(
            swap_amount(total_target_mist(&targets), 3_500_000_000, &targets),
            None,
            "over-funded WAL needs no swap either"
        );
        // Partially funded balance caps the swap at what exists above the floor.
        assert_eq!(
            swap_amount(targets.sui_floor_mist + 500_000_000, 0, &targets),
            Some(500_000_000)
        );
        // At or below the gas floor: nothing to swap.
        assert_eq!(swap_amount(targets.sui_floor_mist, 0, &targets), None);
        assert_eq!(swap_amount(0, 0, &targets), None);
    }

    #[test]
    fn e2e_config_points_at_the_daemon_with_a_boundary_margin() {
        // A walrus blob expires at the BEGINNING of its end epoch, and walrus
        // testnet epochs are 1 day: `epochs = 1` left a run one daily boundary
        // away from losing its blobs. Three epochs cost 3 x 0.0003 WAL of
        // metadata per store — noise against the funding targets.
        let cfg = e2e_walrus_config();
        assert!(
            cfg.contains("publisher_url = \"http://walrus:9000\""),
            "{cfg}"
        );
        assert!(
            cfg.contains("aggregator_url = \"http://walrus:9000\""),
            "{cfg}"
        );
        assert!(cfg.contains("epochs = 3"), "{cfg}");
    }

    #[test]
    fn funding_target_keeps_a_standing_reserve_over_the_daemon_refill() {
        // The 2026-12-11 run refilled the whole WAL holding into the
        // sub-wallet at init; the main wallet then held no WAL coins and the
        // 1s-periodic daemon refiller logged an error every second for the
        // rest of the run. The funding target must stay strictly above the
        // compose service's --wal-refill-amount so the main wallet keeps a
        // standing reserve.
        let targets = FundingTargets::defaults();
        assert!(
            targets.wal_target_frost > 1_000_000_000,
            "target {} must exceed the pinned 1 WAL refill",
            targets.wal_target_frost
        );
        let svc = daemon_service(19335);
        assert!(
            svc.contains("\"1000000000\""),
            "compose pins the 1 WAL refill: {svc}"
        );
    }

    #[test]
    fn wal_balance_line_names_balance_and_target() {
        let line = wal_balance_line(2_500_000_000, 3_000_000_000);
        assert!(
            line.starts_with("e2e: walrus wallet WAL balance = "),
            "{line}"
        );
        assert!(line.contains("2500000000 FROST"), "{line}");
        assert!(line.contains("target 3000000000"), "{line}");
    }

    #[test]
    fn config_source_label_distinguishes_fetched_from_fixture() {
        // `system_object` is the marker the fetch path accepts; a fetched
        // page WITHOUT it is discarded exactly like a failed fetch, so the
        // label must call both cases the fixture.
        assert_eq!(
            config_source_label(Some("system_object: 0x1\n")),
            "fetched canonical"
        );
        assert_eq!(
            config_source_label(Some("<html>docs page moved</html>")),
            "committed fixture"
        );
        assert_eq!(config_source_label(None), "committed fixture");
    }

    #[test]
    fn committed_client_config_is_a_complete_testnet_config() {
        for needle in [
            "system_object",
            "staking_object",
            "exchange_objects",
            "n_shards",
            "fullnode.testnet.sui.io",
        ] {
            assert!(
                CLIENT_CONFIG_FIXTURE.contains(needle),
                "fixture missing {needle}: {CLIENT_CONFIG_FIXTURE}"
            );
        }
    }

    #[test]
    fn prepare_wallet_writes_a_parseable_keystore() {
        let workdir = tempfile::tempdir().expect("tempdir");
        let (keystore, address) =
            prepare_wallet(workdir.path(), &test_operator()).expect("wallet generated");
        let raw = std::fs::read_to_string(&keystore).expect("keystore written");
        let parsed: Vec<String> = serde_json::from_str(&raw).expect("valid JSON array");
        let key = podseq_sui::parse_signer_key(&parsed[0]).expect("parses as flag+key");
        assert_eq!(
            key.public_key().derive_address().to_string(),
            address,
            "the written wallet derives the returned address"
        );
        assert!(
            workdir.path().join("walrus/sub-wallets").exists(),
            "sub-wallets directory pre-created"
        );
    }

    #[test]
    fn processed_client_config_names_the_daemon_wallet() {
        // The walrus binary's own wallet discovery (`./sui_config.yaml` in
        // its cwd, then `~/.sui/sui_config/client.yaml`) never consults
        // `SUI_CONFIG_DIR`, so whatever lands in `client.yaml` must point at
        // the wallet config `prepare_wallet` writes into the container —
        // without this the daemon exits "could not find a valid wallet
        // config file" before readiness (the 2026-12-05 compose-up failure,
        // image 1.61.0, despite the wallet config existing in the mount).
        let processed = with_daemon_wallet_config(CLIENT_CONFIG_FIXTURE);
        let expected_path = format!("{CONTAINER_SUI_CONFIG_DIR}/client.yaml");
        assert!(
            processed.contains(&format!("wallet_config:\n  path: {expected_path}\n")),
            "processed config names the daemon wallet: {processed}"
        );
    }

    #[test]
    fn wallet_config_injection_rewrites_a_fetched_template_block() {
        // The docs-side configs ship a `wallet_config:` template with the
        // path commented out; injecting must fill it in without duplicating
        // the key (duplicate mapping keys are a serde_yaml error).
        let fetched = "system_object: 0x1\nrpc_urls:\n  - https://fullnode.testnet.sui.io:443\nwallet_config:\n# Optional path to the wallet config file.\n# path: ~/.sui/sui_config/client.yaml\n# Sui environment to use.\nactive_env: testnet\n";
        let processed = with_daemon_wallet_config(fetched);
        let expected_path = format!("{CONTAINER_SUI_CONFIG_DIR}/client.yaml");
        assert_eq!(
            processed.matches("wallet_config:").count(),
            1,
            "one wallet_config key: {processed}"
        );
        assert!(
            processed.contains(&format!("wallet_config:\n  path: {expected_path}\n")),
            "path filled in ahead of the template comments: {processed}"
        );
        assert!(
            !processed.contains("\n  path: ~/.sui/"),
            "the commented template path stays commented: {processed}"
        );
    }

    #[test]
    fn wallet_config_injection_replaces_foreign_path_and_address_overrides() {
        // A fetched block already pointing elsewhere must be repointed at
        // our wallet, and an `active_address` override must go — it would
        // redirect the daemon's wallet away from the funded address
        // `prepare_wallet` activates.
        let fetched = "system_object: 0x1\nwallet_config:\n  path: /elsewhere/client.yaml\n  active_address: 0xabcdef0123456789\nrpc_urls:\n  - https://fullnode.testnet.sui.io:443\n";
        let processed = with_daemon_wallet_config(fetched);
        let expected_path = format!("{CONTAINER_SUI_CONFIG_DIR}/client.yaml");
        assert!(
            processed.contains(&format!("wallet_config:\n  path: {expected_path}\n")),
            "repointed at the daemon wallet: {processed}"
        );
        assert!(
            !processed.contains("/elsewhere/client.yaml"),
            "foreign path dropped: {processed}"
        );
        assert!(
            !processed.contains("active_address:"),
            "address override dropped, the wallet config's own pick stands: {processed}"
        );
        assert!(
            processed.contains("rpc_urls:"),
            "everything outside the block untouched: {processed}"
        );
    }

    #[test]
    fn wallet_config_injection_handles_the_inline_path_form() {
        // The publisher-guide form writes the wallet as a bare string value
        // (`wallet_config: /path`); rewrite it as the map form so the path
        // key stays authoritative.
        let fetched = "system_object: 0x1\nwallet_config: /opt/walrus/config/publisher/sui_client.yaml\nrpc_urls:\n  - https://fullnode.testnet.sui.io:443\n";
        let processed = with_daemon_wallet_config(fetched);
        let expected_path = format!("{CONTAINER_SUI_CONFIG_DIR}/client.yaml");
        assert!(
            processed.contains(&format!("wallet_config:\n  path: {expected_path}\n")),
            "inline form rewritten as the map form: {processed}"
        );
        assert!(
            !processed.contains("/opt/walrus/config/publisher/sui_client.yaml"),
            "inline path dropped: {processed}"
        );
    }

    #[test]
    fn wallet_config_injection_is_idempotent() {
        for content in [
            CLIENT_CONFIG_FIXTURE,
            "system_object: 0x1\nwallet_config:\n# path: ~/.sui/sui_config/client.yaml\nrpc_urls:\n  - https://fullnode.testnet.sui.io:443\n",
        ] {
            let once = with_daemon_wallet_config(content);
            let twice = with_daemon_wallet_config(&once);
            assert_eq!(
                once, twice,
                "injecting twice changes nothing: {twice}"
            );
        }
    }

    #[test]
    fn wallet_config_injection_appends_after_the_existing_keys() {
        let content = "system_object: 0x1\nrpc_urls:\n  - https://fullnode.testnet.sui.io:443\n";
        let processed = with_daemon_wallet_config(content);
        let expected_path = format!("{CONTAINER_SUI_CONFIG_DIR}/client.yaml");
        assert!(
            processed.starts_with(content),
            "original keys byte-identical up front: {processed}"
        );
        assert!(
            processed.ends_with(&format!("wallet_config:\n  path: {expected_path}\n")),
            "block appended at the end: {processed}"
        );
    }

    #[test]
    fn client_config_write_lands_in_the_walrus_dir() {
        let workdir = tempfile::tempdir().expect("tempdir");
        let path = write_client_config(workdir.path(), "system_object: 0x1").expect("written");
        assert_eq!(
            std::fs::read_to_string(&path).expect("readback"),
            "system_object: 0x1"
        );
    }
}

/// Live validation against testnet, run explicitly:
/// `cargo test -p podseq-e2e --lib walrus::tests::live -- --ignored --nocapture`
/// with `PODSEQ_LIVE_WAL_KEYSTORE` pointing at a funded keystore JSON.
#[cfg(test)]
mod live {
    use super::*;
    use crate::faucet::TESTNET_FAUCET;

    #[tokio::test]
    #[ignore]
    async fn swap_exchanges_one_sui_for_wal() {
        let keystore = std::env::var("PODSEQ_LIVE_WAL_KEYSTORE")
            .expect("set PODSEQ_LIVE_WAL_KEYSTORE to a funded keystore JSON");
        let rpc = "https://fullnode.testnet.sui.io:443";
        let key = wallet_key_for(
            Path::new(&keystore),
            &std::env::var("PODSEQ_LIVE_WAL_ADDRESS")
                .expect("set PODSEQ_LIVE_WAL_ADDRESS to the funded address")
                .parse()
                .expect("parsing the address"),
        )
        .expect("picking the funded entry");
        let sender = key.public_key().derive_address();
        let balance = podseq_sui::settlement::sui_balance(rpc, &sender.to_string())
            .await
            .expect("reading balance");
        println!("live swap: sender {sender} balance {balance} MIST");
        swap_sui_for_wal(rpc, &key, 1_000_000_000, &[1_000_000_000])
            .await
            .expect("live swap");
        println!("live swap: exchanged 1 SUI for WAL at the testnet exchange");
    }

    /// The full funding flow on a fresh wallet, exactly as CI runs it — the
    /// 2026-11-27 failure lived in the fund_wallet wiring (the swap decided
    /// from the stale pre-refill balance), which the swap-only probe never
    /// reached. Run explicitly:
    /// `cargo test -p podseq-e2e --lib walrus::live::fund_wallet_funds_a_fresh_wallet -- --ignored --nocapture`
    /// (needs the release refill helper: `cargo build --release -p podseq-e2e --bin faucet-refill`;
    /// spends ~10 faucet PoW rounds, several minutes).
    #[tokio::test]
    #[ignore]
    async fn fund_wallet_funds_a_fresh_wallet() {
        let workdir = tempfile::tempdir().expect("tempdir");
        let operator = Ed25519PrivateKey::new([0x42; 32]);
        let (keystore, address) =
            prepare_wallet(workdir.path(), &operator).expect("wallet generated");
        let rpc = "https://fullnode.testnet.sui.io:443";
        fund_wallet(&address, &keystore, rpc, TESTNET_FAUCET, None, None)
            .await
            .expect("funding the fresh wallet");
        let targets = FundingTargets::defaults();

        let rpc_client = sui_rpc::Client::new(rpc).expect("rpc client");
        let mut sui = 0;
        let mut wal = 0;
        use futures::StreamExt;
        let mut request = sui_rpc::proto::sui::rpc::v2::ListBalancesRequest::default();
        request.owner = Some(address.clone());
        let stream = rpc_client.list_balances(request);
        futures::pin_mut!(stream);
        while let Some(item) = stream.next().await {
            let balance = item.expect("balance entry");
            let coin_type = balance.coin_type.clone().unwrap_or_default();
            let amount = balance.balance.unwrap_or(0);
            println!("balance {coin_type}: {amount}");
            if coin_type.ends_with("::sui::SUI") {
                sui = amount;
            }
            if coin_type.ends_with("::wal::WAL") {
                wal = amount;
            }
        }
        assert!(
            wal >= targets.wal_target_frost,
            "the swap landed the WAL target: {wal}"
        );
        assert!(
            sui >= targets.sui_floor_mist,
            "the gas floor survived the swap and the coins: {sui}"
        );
        println!("funded {address}: sui {sui} MIST, wal {wal} FROST");
    }
}
