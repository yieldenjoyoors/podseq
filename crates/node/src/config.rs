//! Node configuration.
//!
//! A single TOML file wires together every component:
//!
//! ```toml
//! [reth]
//! engine_url = "http://localhost:8551"
//! jwt_path   = "jwt.hex"
//!
//! [walrus]
//! epochs = 53               # 0/unset → max (53 ≈ 2 years)
//!
//! [signer]
//! key_path = "sequencer.key"      # sequencer mode
//! sequencer_pubkey = "..."        # full node mode (required; the base64
//!                                 # ed25519 public key from the banner)
//! ```

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// Top-level node configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub reth: RethConfig,
    #[serde(default)]
    pub walrus: WalrusConfig,
    #[serde(default)]
    pub sui: SuiConfig,
    #[serde(default)]
    pub signer: SignerConfig,
    #[serde(default)]
    pub sequencer: SequencerConfig,
    #[serde(default)]
    pub bridge: BridgeConfig,
    #[serde(default)]
    pub p2p: P2pConfig,
    #[serde(default)]
    pub metrics: MetricsConfig,
    #[serde(default)]
    pub rpc_proxy: RpcProxyConfig,
    /// Directory for persistent chain state and blocks.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// Node mode: "sequencer" or "full".
    #[serde(default = "default_mode")]
    pub mode: String,
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("./data")
}

fn default_mode() -> String {
    "sequencer".into()
}

/// Reth execution-engine connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RethConfig {
    /// Engine API URL (auth via JWT).
    #[serde(default = "default_engine_url")]
    pub engine_url: String,
    /// Eth RPC URL for mempool access.
    #[serde(default = "default_rpc_url")]
    pub rpc_url: String,
    /// Path to the Engine API JWT secret.
    pub jwt_path: PathBuf,
}

fn default_rpc_url() -> String {
    "http://localhost:8545".into()
}

fn default_engine_url() -> String {
    "http://localhost:8551".into()
}

/// Walrus DA publisher/aggregator and blob settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalrusConfig {
    /// Walrus publisher endpoint.
    #[serde(default = "default_publisher")]
    pub publisher_url: String,
    /// Walrus aggregator endpoint.
    #[serde(default = "default_aggregator")]
    pub aggregator_url: String,
    /// Blob storage duration in epochs; 0/unset → max (53 ≈ 2 years).
    #[serde(default = "default_epochs")]
    pub epochs: u64,
    /// Flush a DA blob once buffered blocks reach this size.
    #[serde(default = "default_batch_size_bytes")]
    pub batch_size_bytes: usize,
    /// Flush a DA blob once the oldest buffered block has waited this long,
    /// even if the size threshold was never reached. Keeps settlement lag
    /// bounded under low traffic: the on-chain force-inclusion cursor only
    /// advances on settle, and it must stay well inside the inbox's 10-minute
    /// inclusion window. `0` disables the age flush (batching is size-only).
    #[serde(default = "default_batch_flush_ms")]
    pub batch_flush_ms: u64,
    /// Bearer token for authenticated publishers.
    /// Leave unset when using an open  publisher.
    #[serde(default)]
    pub publisher_auth_token: Option<String>,
}

fn default_publisher() -> String {
    podseq_sui::TESTNET_PUBLISHER.into()
}

fn default_aggregator() -> String {
    podseq_sui::TESTNET_AGGREGATOR.into()
}

fn default_epochs() -> u64 {
    podseq_sui::MAX_EPOCHS
}

fn default_batch_size_bytes() -> usize {
    64 * 1024
}

/// Two minutes: five flush opportunities inside the inbox's 10-minute
/// inclusion window, so batching alone can never let the on-chain inclusion
/// cursor outlive a force-inclusion deadline.
fn default_batch_flush_ms() -> u64 {
    120_000
}

impl Default for WalrusConfig {
    fn default() -> Self {
        Self {
            publisher_url: default_publisher(),
            aggregator_url: default_aggregator(),
            epochs: default_epochs(),
            batch_size_bytes: default_batch_size_bytes(),
            batch_flush_ms: default_batch_flush_ms(),
            publisher_auth_token: None,
        }
    }
}

/// Sui settlement and RPC settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuiConfig {
    /// Sui fullnode RPC URL.
    #[serde(default = "default_sui_rpc")]
    pub rpc_url: String,
    /// Path to the Move package directory (must contain a `build/` subdir).
    #[serde(default = "default_move_dir")]
    pub move_dir: PathBuf,
    /// Deployed settlement Move package ID.
    #[serde(default)]
    pub settlement_package_id: Option<String>,
    /// SettlerCap object ID (owned by the sequencer).
    #[serde(default)]
    pub settler_cap_id: Option<String>,
    /// Shared settlement Registry object ID.
    #[serde(default)]
    pub registry_id: Option<String>,
    /// Shared force-inclusion Inbox object ID.
    #[serde(default)]
    pub inbox_id: Option<String>,
    /// The Registry's `OpsCap` object ID, minted to the deployer by the
    /// first-start entombment ceremony. Recorded here so the cold-custody
    /// holder can steer window changes and upgrades without digging through
    /// deploy logs. `None` for deployments attached to IDs from before the
    /// ceremony persisted it.
    #[serde(default)]
    pub ops_cap_id: Option<String>,
    /// Path to the staged next signer key (suiprivkey) for cap rotation.
    ///
    /// Key ceremony: `keyring generate` mints the key here and the address is
    /// funded with SUI; the sequencer pre-authorizes it with a rotation
    /// request, claims it on schedule, swaps the running signers, and retires
    /// the old key. Unset leaves the watcher in observe-only mode.
    #[serde(default)]
    pub rotation_key_path: Option<PathBuf>,
    /// Anchors each settled block's state root in the settle PTB
    /// (`settlement::commit_state_root`). On by default: it is the proof
    /// anchor balance proofs verify against. Pin off only while the deployed
    /// Move package predates the entrypoint — the appended call would abort
    /// the whole settle PTB.
    #[serde(default = "default_true")]
    pub commit_state_roots: bool,
    /// Verifies each settled block's state root against this node's own
    /// execution and the on-chain anchor (`settlement::commit_state_root`)
    /// before finalizing further heights. On by default: an anchor that
    /// disagrees with the executed chain is a provable sequencer failure,
    /// and finalizing past it would launder the divergence.
    #[serde(default = "default_true")]
    pub verify_state_roots: bool,
    /// Follows the Registry's chain-published active-package pointer
    /// (`settlement::activate_package`, advanced in the upgrade ceremony's
    /// own block): Move calls repoint to the recorded id without a config
    /// edit per node per upgrade. On by default; the configured
    /// `settlement_package_id` stays the ORIGIN id forever. Pin off to keep
    /// the configured id regardless of the pointer.
    #[serde(default = "default_true")]
    pub follow_package_pointer: bool,
    /// Path to the funded reserve key (suiprivkey) that tops up the
    /// settlement key's gas. Unset keeps the balance gauges but never moves
    /// coins.
    #[serde(default)]
    pub reserve_key_path: Option<PathBuf>,
    /// Top up once the settlement key's balance falls strictly below this
    /// (mist).
    #[serde(default = "default_gas_min_balance")]
    pub gas_min_balance_mist: u64,
    /// Amount moved per top-up (mist).
    #[serde(default = "default_gas_topup_amount")]
    pub gas_topup_amount_mist: u64,
    /// The reserve never dips below this (mist): a dose that would
    /// undercut the floor is refused.
    #[serde(default = "default_gas_reserve_floor")]
    pub gas_reserve_floor_mist: u64,
}

fn default_gas_min_balance() -> u64 {
    podseq_sui::gas::TopUpPolicy::default().min_balance_mist
}

fn default_gas_topup_amount() -> u64 {
    podseq_sui::gas::TopUpPolicy::default().topup_amount_mist
}

fn default_gas_reserve_floor() -> u64 {
    podseq_sui::gas::TopUpPolicy::default().reserve_floor_mist
}

fn default_sui_rpc() -> String {
    "https://fullnode.testnet.sui.io:443".into()
}

fn default_true() -> bool {
    true
}

fn default_move_dir() -> PathBuf {
    PathBuf::from("./move")
}

impl Default for SuiConfig {
    fn default() -> Self {
        Self {
            rpc_url: default_sui_rpc(),
            move_dir: default_move_dir(),
            settlement_package_id: None,
            settler_cap_id: None,
            registry_id: None,
            inbox_id: None,
            ops_cap_id: None,
            rotation_key_path: None,
            commit_state_roots: true,
            verify_state_roots: true,
            follow_package_pointer: true,
            reserve_key_path: None,
            gas_min_balance_mist: default_gas_min_balance(),
            gas_topup_amount_mist: default_gas_topup_amount(),
            gas_reserve_floor_mist: default_gas_reserve_floor(),
        }
    }
}

/// Sequencer signing keys (mode-dependent).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignerConfig {
    /// Sequencer signing key (suiprivkey); required in sequencer mode.
    #[serde(default = "default_signer_key_path")]
    pub key_path: Option<PathBuf>,
    /// Sequencer ed25519 pubkey (hex); required in full node mode.
    #[serde(default)]
    pub sequencer_pubkey: Option<String>,
}

impl Default for SignerConfig {
    fn default() -> Self {
        Self {
            key_path: default_signer_key_path(),
            sequencer_pubkey: None,
        }
    }
}

fn default_signer_key_path() -> Option<PathBuf> {
    Some(PathBuf::from("sequencer.key"))
}

/// Peer-to-peer networking settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pConfig {
    /// Path to the p2p identity key file.
    #[serde(default = "default_p2p_key_path")]
    pub key_path: Option<String>,
    /// Socket address to listen on.
    #[serde(default = "default_p2p_listen")]
    pub listen_addr: String,
    /// Advertised dial-back address (may differ from `listen_addr` behind NAT).
    pub dialable_addr: Option<String>,
    /// Format: "pubkey_hex@addr:port".
    #[serde(default)]
    pub bootstrap_peers: Vec<String>,
    /// Disable p2p networking.
    #[serde(default)]
    pub no_p2p: bool,
    /// Admit peers from the registry-published committee book (chain state)
    /// instead of the static `bootstrap_peers` list. Requires
    /// `sui.settlement_package_id` and `sui.registry_id`.
    #[serde(default)]
    pub registry_admission: bool,
    /// Publish this node's p2p identity and dialable address to the
    /// registry committee book at startup (sequencer mode). Requires
    /// `p2p.dialable_addr`, `sui.settlement_package_id` and
    /// `sui.registry_id`; failures are retried a bounded number of times
    /// and then logged (the publish is an idempotent upsert).
    #[serde(default = "default_p2p_advertise")]
    pub advertise: bool,
}

fn default_p2p_advertise() -> bool {
    true
}

/// Enshrined bridge configuration.
///
/// When `enabled`, the sequencer runs an in-process relayer that mints on L2 for
/// each Sui deposit and releases on Sui for each L2 burn. See
/// `move/sources/bridge.move` and `solidity/Bridge.sol`.
///
/// The L2 side needs no address/chain-id here: the `Bridge` is a genesis
/// predeploy at a fixed address (`bridge::BRIDGE_PREDEPLOY_ADDRESS`), and the
/// chain id is read from Reth via `eth_chainId` at startup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeConfig {
    /// Enable the bridge relayer.
    #[serde(default)]
    pub enabled: bool,
    /// `BridgeCap` object ID (owned by the sequencer). Auto-created on first
    /// start via `bridge::initialize` if unset.
    #[serde(default)]
    pub cap_id: Option<String>,
    /// Shared `Vault` object ID. Auto-created on first start if unset.
    #[serde(default)]
    pub vault_id: Option<String>,
    /// The Vault's `OpsCap` object ID (steering custody, minted to the
    /// deployer by `initialize`). Persisted at auto-deploy so steering
    /// ceremonies can name it without owned-object discovery. Unset on
    /// deployments configured before the field existed.
    #[serde(default)]
    pub ops_cap_id: Option<String>,
    /// Path to the relayer EVM private key (raw 32-byte secp256k1 hex). Its
    /// address must be the factory's `relayer` (set via
    /// `BridgeFactory.initialize`) and be funded for gas.
    #[serde(default = "default_relayer_key_path")]
    pub l2_relayer_key_path: Option<PathBuf>,
    /// Path to the operator EVM key (raw 32-byte secp256k1 hex) that signs
    /// carrier transactions for forced submissions the pool rejects raw —
    /// bytes that decode to nothing can never be included, and their deadline
    /// would halt the chain. Usually the same key as `l2_relayer_key_path`.
    /// Unset keeps the containment behavior: the entry stays pending and the
    /// deadline halts the chain. The key must be funded for L2 gas.
    #[serde(default)]
    pub l2_carrier_key_path: Option<PathBuf>,
    /// Relayer poll interval, in milliseconds.
    #[serde(default = "default_bridge_poll_ms")]
    pub poll_interval_ms: u64,
}

fn default_bridge_poll_ms() -> u64 {
    2000
}

fn default_relayer_key_path() -> Option<PathBuf> {
    Some(PathBuf::from("relayer.key"))
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cap_id: None,
            vault_id: None,
            ops_cap_id: None,
            l2_relayer_key_path: default_relayer_key_path(),
            l2_carrier_key_path: None,
            poll_interval_ms: default_bridge_poll_ms(),
        }
    }
}

impl Default for P2pConfig {
    fn default() -> Self {
        Self {
            key_path: default_p2p_key_path(),
            listen_addr: default_p2p_listen(),
            dialable_addr: None,
            bootstrap_peers: Vec::new(),
            no_p2p: false,
            registry_admission: false,
            advertise: true,
        }
    }
}

fn default_p2p_key_path() -> Option<String> {
    Some("p2p.key".into())
}

fn default_p2p_listen() -> String {
    "0.0.0.0:9000".into()
}

/// Prometheus metrics endpoint configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsConfig {
    /// Expose a Prometheus `/metrics` HTTP endpoint.
    #[serde(default = "default_metrics_enabled")]
    pub enabled: bool,
    /// Address to bind the metrics HTTP server.
    #[serde(default = "default_metrics_listen")]
    pub listen_addr: String,
}

fn default_metrics_enabled() -> bool {
    false
}

fn default_metrics_listen() -> String {
    "0.0.0.0:9090".into()
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: default_metrics_enabled(),
            listen_addr: default_metrics_listen(),
        }
    }
}

/// Rate-limiting reverse proxy in front of Reth's public JSON-RPC.
///
/// The proxy listens on the public interface and forwards to the upstream
/// (Reth on loopback) so untrusted traffic is bounded before it reaches the
/// node. Block production is unaffected: the sequencer's Engine API drive
/// uses Reth's separate JWT-authenticated port directly.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcProxyConfig {
    /// Expose the rate-limited public RPC proxy.
    #[serde(default = "default_rpc_proxy_enabled")]
    pub enabled: bool,
    /// Address to bind the proxy (the publicly reachable one).
    #[serde(default = "default_rpc_proxy_listen")]
    pub listen_addr: String,
    /// Upstream JSON-RPC URL to forward to (Reth on loopback).
    #[serde(default = "default_rpc_proxy_upstream")]
    pub upstream: String,
    /// Sustained requests per second per client IP.
    #[serde(default = "default_rpc_proxy_rate")]
    pub requests_per_second: f64,
    /// Bucket capacity: requests a fresh client can burst.
    #[serde(default = "default_rpc_proxy_burst")]
    pub burst: u32,
    /// Largest accepted request body in bytes; larger bodies are rejected
    /// with 413 before any upstream work.
    #[serde(default = "default_rpc_proxy_max_body")]
    pub max_body_bytes: usize,
    /// Concurrent upstream requests the proxy will have in flight; beyond
    /// it, new requests get 503 instead of queueing unboundedly.
    #[serde(default = "default_rpc_proxy_max_in_flight")]
    pub max_in_flight: usize,
    /// Proxy hops whose `X-Forwarded-For` is believed. Empty means every
    /// request's client is the direct peer address.
    #[serde(default)]
    pub trusted_proxies: Vec<std::net::IpAddr>,
}

fn default_rpc_proxy_enabled() -> bool {
    false
}

fn default_rpc_proxy_listen() -> String {
    "0.0.0.0:18545".into()
}

fn default_rpc_proxy_upstream() -> String {
    "http://127.0.0.1:8545".into()
}

fn default_rpc_proxy_rate() -> f64 {
    10.0
}

fn default_rpc_proxy_burst() -> u32 {
    25
}

fn default_rpc_proxy_max_body() -> usize {
    1024 * 1024
}

fn default_rpc_proxy_max_in_flight() -> usize {
    256
}

impl Default for RpcProxyConfig {
    fn default() -> Self {
        Self {
            enabled: default_rpc_proxy_enabled(),
            listen_addr: default_rpc_proxy_listen(),
            upstream: default_rpc_proxy_upstream(),
            requests_per_second: default_rpc_proxy_rate(),
            burst: default_rpc_proxy_burst(),
            max_body_bytes: default_rpc_proxy_max_body(),
            max_in_flight: default_rpc_proxy_max_in_flight(),
            trusted_proxies: Vec::new(),
        }
    }
}

/// Sequencer block-production settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SequencerConfig {
    /// Block production interval, in milliseconds.
    #[serde(default = "default_block_time_ms")]
    pub block_time_ms: u64,
    /// Fee recipient (20-byte Ethereum address).
    #[serde(default = "default_fee_recipient")]
    pub fee_recipient: String,
    /// Initial head block hash; if unset, the sequencer queries Reth.
    #[serde(default)]
    pub genesis_hash: Option<String>,
}

fn default_block_time_ms() -> u64 {
    2000
}

fn default_fee_recipient() -> String {
    "0x0000000000000000000000000000000000000000".into()
}

impl Default for SequencerConfig {
    fn default() -> Self {
        Self {
            block_time_ms: default_block_time_ms(),
            fee_recipient: default_fee_recipient(),
            genesis_hash: None,
        }
    }
}

impl Config {
    /// Loads config from a TOML file.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config from {}", path.display()))?;
        Self::parse_str(&text)
    }

    /// Parses config from a TOML string.
    pub fn parse_str(text: &str) -> Result<Self> {
        toml::from_str(text).context("parsing config TOML")
    }

    /// Serializes the config to TOML.
    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).context("serializing config")
    }

    /// Writes the config atomically (tmp + rename) so a crash mid-write cannot
    /// destroy deployed settlement or bridge object IDs.
    pub fn save(&self, path: &Path) -> Result<()> {
        self.write(path, |from, to| std::fs::rename(from, to))
    }

    fn write(&self, path: &Path, rename: fn(&Path, &Path) -> std::io::Result<()>) -> Result<()> {
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, self.to_toml()?)
            .with_context(|| format!("writing config to {}", tmp.display()))?;
        if let Err(e) = rename(&tmp, path) {
            std::fs::copy(&tmp, path).with_context(|| {
                format!(
                    "copying config into place at {} (rename failed: {e})",
                    path.display()
                )
            })?;
            let _ = std::fs::remove_file(&tmp);
        }
        Ok(())
    }

    /// Returns a default testnet config.
    pub fn testnet() -> Self {
        Self {
            reth: RethConfig {
                engine_url: default_engine_url(),
                rpc_url: default_rpc_url(),
                jwt_path: PathBuf::from("jwt.hex"),
            },
            walrus: WalrusConfig::default(),
            sui: SuiConfig::default(),
            signer: SignerConfig::default(),
            sequencer: SequencerConfig::default(),
            bridge: BridgeConfig::default(),
            p2p: P2pConfig::default(),
            metrics: MetricsConfig::default(),
            rpc_proxy: RpcProxyConfig::default(),
            data_dir: default_data_dir(),
            mode: default_mode(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_config() {
        let toml = r#"
[reth]
engine_url = "http://localhost:8551"
jwt_path = "jwt.hex"

[walrus]
epochs = 5

[sui]
rpc_url = "https://fullnode.mainnet.sui.io:443"
settlement_package_id = "0xabc"

[signer]
key_path = "sequencer.key"
"#;
        let config = Config::parse_str(toml).unwrap();
        assert_eq!(config.reth.engine_url, "http://localhost:8551");
        assert_eq!(config.walrus.epochs, 5);
        assert_eq!(config.sui.settlement_package_id.as_deref(), Some("0xabc"));
        assert_eq!(config.signer.key_path, Some(PathBuf::from("sequencer.key")));
    }

    #[test]
    fn sui_follow_package_pointer_defaults_on_and_pins_off() {
        let config = Config::parse_str("[reth]\njwt_path = \"jwt.hex\"\n").unwrap();
        assert!(config.sui.follow_package_pointer);

        let config = Config::parse_str(
            "[reth]\njwt_path = \"jwt.hex\"\n\n[sui]\nfollow_package_pointer = false\n",
        )
        .unwrap();
        assert!(!config.sui.follow_package_pointer);
    }

    #[test]
    fn sui_ops_cap_id_parses_and_defaults_to_none() {
        let config = Config::parse_str("[reth]\njwt_path = \"jwt.hex\"\n").unwrap();
        assert_eq!(config.sui.ops_cap_id, None);

        let config =
            Config::parse_str("[reth]\njwt_path = \"jwt.hex\"\n\n[sui]\nops_cap_id = \"0xcap\"\n")
                .unwrap();
        assert_eq!(config.sui.ops_cap_id.as_deref(), Some("0xcap"));
    }

    #[test]
    fn bridge_ops_cap_id_parses_and_defaults_to_none() {
        // The Vault's steering cap is persisted at auto-deploy so steering
        // ceremonies (and the rotation drill) can name both OpsCaps without
        // owned-object discovery.
        let config = Config::parse_str("[reth]\njwt_path = \"jwt.hex\"\n").unwrap();
        assert_eq!(config.bridge.ops_cap_id, None);

        let config = Config::parse_str(
            "[reth]\njwt_path = \"jwt.hex\"\n\n[bridge]\nops_cap_id = \"0xcap\"\n",
        )
        .unwrap();
        assert_eq!(config.bridge.ops_cap_id.as_deref(), Some("0xcap"));
    }

    #[test]
    fn sui_commit_state_roots_defaults_on_and_pins_off() {
        let config = Config::parse_str("[reth]\njwt_path = \"jwt.hex\"\n").unwrap();
        assert!(config.sui.commit_state_roots);

        let config = Config::parse_str(
            "[reth]\njwt_path = \"jwt.hex\"\n\n[sui]\ncommit_state_roots = false\n",
        )
        .unwrap();
        assert!(!config.sui.commit_state_roots);
    }

    #[test]
    fn sui_verify_state_roots_defaults_on_and_pins_off() {
        let config = Config::parse_str("[reth]\njwt_path = \"jwt.hex\"\n").unwrap();
        assert!(config.sui.verify_state_roots);

        let config = Config::parse_str(
            "[reth]\njwt_path = \"jwt.hex\"\n\n[sui]\nverify_state_roots = false\n",
        )
        .unwrap();
        assert!(!config.sui.verify_state_roots);
    }

    #[test]
    fn gas_topup_fields_default_to_the_policy_defaults() {
        let config = Config::parse_str("[reth]\njwt_path = \"jwt.hex\"\n").unwrap();
        let policy = podseq_sui::gas::TopUpPolicy::default();
        assert_eq!(config.sui.reserve_key_path, None);
        assert_eq!(config.sui.gas_min_balance_mist, policy.min_balance_mist);
        assert_eq!(config.sui.gas_topup_amount_mist, policy.topup_amount_mist);
        assert_eq!(config.sui.gas_reserve_floor_mist, policy.reserve_floor_mist);
    }

    #[test]
    fn gas_topup_fields_parse_from_toml() {
        let config = Config::parse_str(
            "[reth]\njwt_path = \"jwt.hex\"\n\n[sui]\nreserve_key_path = \"reserve.key\"\ngas_min_balance_mist = 1000\ngas_topup_amount_mist = 2000\ngas_reserve_floor_mist = 500\n",
        )
        .unwrap();
        assert_eq!(
            config.sui.reserve_key_path,
            Some(PathBuf::from("reserve.key"))
        );
        assert_eq!(config.sui.gas_min_balance_mist, 1000);
        assert_eq!(config.sui.gas_topup_amount_mist, 2000);
        assert_eq!(config.sui.gas_reserve_floor_mist, 500);
    }

    #[test]
    fn applies_defaults_for_missing_sections() {
        let toml = r#"
[reth]
jwt_path = "jwt.hex"
"#;
        let config = Config::parse_str(toml).unwrap();
        assert_eq!(config.reth.engine_url, "http://localhost:8551");
        assert!(config.walrus.publisher_url.contains("walrus-testnet"));
        assert_eq!(config.walrus.epochs, podseq_sui::MAX_EPOCHS);
        assert_eq!(config.signer.key_path, Some(PathBuf::from("sequencer.key")));
    }

    #[test]
    fn rejects_missing_jwt_path() {
        let toml = r#"
[reth]
engine_url = "http://localhost:8551"
"#;
        assert!(Config::parse_str(toml).is_err());
    }

    #[test]
    fn roundtrips_through_serialize() {
        let config = Config::testnet();
        let serialized = toml::to_string(&config).unwrap();
        let parsed = Config::parse_str(&serialized).unwrap();
        assert_eq!(parsed.reth.jwt_path, config.reth.jwt_path);
        assert_eq!(parsed.walrus.epochs, config.walrus.epochs);
    }

    #[test]
    fn bridge_defaults() {
        // The Bridge is a genesis predeploy at a fixed address, and the chain id
        // is read from Reth.
        let config = Config::parse_str("[reth]\njwt_path = \"jwt.hex\"\n").unwrap();
        let bridge = &config.bridge;
        assert!(!bridge.enabled);
        assert_eq!(
            bridge.l2_relayer_key_path,
            Some(PathBuf::from("relayer.key"))
        );
        assert_eq!(bridge.poll_interval_ms, 2000);
    }

    #[test]
    fn parses_bridge_with_sui_ids() {
        let toml = r#"
[reth]
jwt_path = "jwt.hex"

[bridge]
enabled = true
cap_id = "0xcap"
vault_id = "0xvault"
l2_relayer_key_path = "relayer.key"
"#;
        let config = Config::parse_str(toml).unwrap();
        assert!(config.bridge.enabled);
        assert_eq!(config.bridge.cap_id.as_deref(), Some("0xcap"));
        assert_eq!(config.bridge.vault_id.as_deref(), Some("0xvault"));
    }

    #[test]
    fn metrics_defaults_when_missing() {
        let config = Config::parse_str("[reth]\njwt_path = \"jwt.hex\"\n").unwrap();
        assert!(!config.metrics.enabled);
        assert_eq!(config.metrics.listen_addr, "0.0.0.0:9090");
    }

    #[test]
    fn parses_metrics_config() {
        let toml = r#"
[reth]
jwt_path = "jwt.hex"

[metrics]
enabled = true
listen_addr = "127.0.0.1:9100"
"#;
        let config = Config::parse_str(toml).unwrap();
        assert!(config.metrics.enabled);
        assert_eq!(config.metrics.listen_addr, "127.0.0.1:9100");
    }

    #[test]
    fn metrics_roundtrips_through_serialize() {
        let config = Config::testnet();
        let serialized = toml::to_string(&config).unwrap();
        let parsed = Config::parse_str(&serialized).unwrap();
        assert_eq!(parsed.metrics.enabled, config.metrics.enabled);
        assert_eq!(parsed.metrics.listen_addr, config.metrics.listen_addr);
    }

    #[test]
    fn rpc_proxy_defaults_when_missing() {
        let config = Config::parse_str("[reth]\njwt_path = \"jwt.hex\"\n").unwrap();
        let proxy = &config.rpc_proxy;
        assert!(!proxy.enabled);
        assert_eq!(proxy.listen_addr, "0.0.0.0:18545");
        assert_eq!(proxy.upstream, "http://127.0.0.1:8545");
        assert_eq!(proxy.requests_per_second, 10.0);
        assert_eq!(proxy.burst, 25);
        assert_eq!(proxy.max_body_bytes, 1024 * 1024);
        assert_eq!(proxy.max_in_flight, 256);
        assert!(proxy.trusted_proxies.is_empty());
    }

    #[test]
    fn parses_rpc_proxy_config() {
        let toml = r#"
[reth]
jwt_path = "jwt.hex"

[rpc_proxy]
enabled = true
listen_addr = "0.0.0.0:18545"
upstream = "http://127.0.0.1:8545"
requests_per_second = 5.5
burst = 10
max_body_bytes = 4096
max_in_flight = 8
trusted_proxies = ["10.0.0.1", "10.0.0.2"]
"#;
        let config = Config::parse_str(toml).unwrap();
        let proxy = &config.rpc_proxy;
        assert!(proxy.enabled);
        assert_eq!(proxy.listen_addr, "0.0.0.0:18545");
        assert_eq!(proxy.upstream, "http://127.0.0.1:8545");
        assert_eq!(proxy.requests_per_second, 5.5);
        assert_eq!(proxy.burst, 10);
        assert_eq!(proxy.max_body_bytes, 4096);
        assert_eq!(proxy.max_in_flight, 8);
        assert_eq!(
            proxy.trusted_proxies,
            vec![
                "10.0.0.1".parse::<std::net::IpAddr>().unwrap(),
                "10.0.0.2".parse::<std::net::IpAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn rpc_proxy_roundtrips_through_serialize() {
        let config = Config::testnet();
        let serialized = toml::to_string(&config).unwrap();
        let parsed = Config::parse_str(&serialized).unwrap();
        assert_eq!(parsed.rpc_proxy, config.rpc_proxy);
    }

    fn tmp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "podseq-config-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn save_replaces_existing_file_and_leaves_no_tmp() {
        let dir = tmp_dir();
        let path = dir.join("podseq.toml");
        std::fs::write(&path, "[reth]\njwt_path = \"old.hex\"\n").unwrap();

        let mut config = Config::parse_str("[reth]\njwt_path = \"jwt.hex\"\n").unwrap();
        config.sui.registry_id = Some("0xreg".into());
        config.save(&path).unwrap();

        let reloaded = Config::load(&path).unwrap();
        assert_eq!(reloaded.sui.registry_id.as_deref(), Some("0xreg"));
        assert!(!path.with_extension("toml.tmp").exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn save_falls_back_to_in_place_copy_when_rename_fails() {
        // A single-file bind mount (docker `-v podseq.toml:/etc/podseq/podseq.toml`)
        // is a mount point: rename onto it returns EBUSY (os error 16). Simulate
        // that and assert the config still lands in the existing file, since the
        // e2e harness and operators read it back from the host.
        let dir = tmp_dir();
        let path = dir.join("podseq.toml");
        std::fs::write(&path, "[reth]\njwt_path = \"old.hex\"\n").unwrap();

        let mut config = Config::parse_str("[reth]\njwt_path = \"jwt.hex\"\n").unwrap();
        config.sui.registry_id = Some("0xreg".into());
        config
            .write(&path, |_, _| Err(std::io::Error::from_raw_os_error(16)))
            .unwrap();

        let reloaded = Config::load(&path).unwrap();
        assert_eq!(reloaded.sui.registry_id.as_deref(), Some("0xreg"));
        assert!(!path.with_extension("toml.tmp").exists());
        std::fs::remove_dir_all(&dir).ok();
    }
}
