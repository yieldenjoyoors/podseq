//! podseq binary: an EVM L2 sequencer that posts to Walrus and settles on Sui.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tracing::{info, warn};

use podseq_core::runtime::{RunnerTrait as _, Supervisor as _};

use podseq::block_signer;
use podseq::bridge;
use podseq::config::{Config, P2pConfig as ConfigP2p};
use podseq::full_node;
use podseq::gas;
use podseq::inbox;
use podseq::keyring;
use podseq::mcp;
use podseq::metrics;
use podseq::rotation;
use podseq::rpc_proxy;
use podseq::runner;
use podseq::settlement;

#[derive(Debug, Parser)]
#[command(name = "podseq", version, about = "EVM L2 sequencer on Walrus and Sui")]
struct Cli {
    #[arg(short, long, env = "PODSEQ_CONFIG", global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    Init {
        #[command(subcommand)]
        action: InitCommands,
    },
    Keyring {
        #[command(subcommand)]
        action: KeyringCommands,
    },
    /// Start the node (sequencer or full node, depending on config `mode`).
    Start,
    /// Show chain height and settlement status.
    Status,
    /// Serve a read-only MCP (Model Context Protocol) endpoint for LLM clients.
    Mcp {
        /// Address to bind (default: 127.0.0.1:9101).
        #[arg(long, default_value = mcp::DEFAULT_LISTEN_ADDR)]
        listen: SocketAddr,
    },
}

#[derive(Debug, Subcommand)]
enum InitCommands {
    /// Generate a default config file.
    Config {
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum KeyringCommands {
    /// Generate a new signer key (settlement + block signing).
    GenerateKey {
        #[arg(short, long, default_value = "sequencer.key")]
        out: PathBuf,
    },
    /// Generate a secp256k1 EVM key for the bridge relayer (L2 mint/burn).
    GenerateEvmKey {
        #[arg(short, long, default_value = "relayer.key")]
        out: PathBuf,
    },
    /// Show configured keys and their derived addresses.
    List,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    run(Cli::parse())
}

/// Dispatches one parsed command, separate from `main` so the dispatch is
/// callable without the tracing setup.
fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Init { action } => match action {
            InitCommands::Config { out } => {
                let config = Config::testnet();
                match out {
                    Some(path) => {
                        config.save(&path)?;
                        info!(path = %path.display(), "wrote config");
                    }
                    None => println!("{}", config.to_toml()?),
                }
            }
        },

        Commands::Keyring { action } => match action {
            KeyringCommands::GenerateKey { out } => {
                keyring::generate_signer(&out)?;
            }
            KeyringCommands::GenerateEvmKey { out } => {
                keyring::generate_evm_key(&out)?;
            }
            KeyringCommands::List => {
                let config = load_config(&cli.config)?;
                keyring::list(&config);
            }
        },

        Commands::Status => {
            let config = load_config(&cli.config)?;
            let auth = podseq_engine::Auth::from_file(&config.reth.jwt_path)
                .with_context(|| format!("loading JWT from {}", config.reth.jwt_path.display()))?;
            let engine = podseq_engine::Engine::new(&config.reth.engine_url, auth)?;
            let rt = tokio::runtime::Runtime::new()?;
            match rt.block_on(engine.block_number()) {
                Ok(height) => println!("Reth block height: {height}"),
                Err(e) => println!("Reth: unreachable ({e})"),
            }
            match &config.sui.settlement_package_id {
                Some(pkg) => println!("Settlement package: {pkg}"),
                None => println!("Settlement: not configured"),
            }
        }

        Commands::Mcp { listen } => {
            let config = load_config(&cli.config)?;
            let server =
                mcp::McpServer::from_config(&config).context("building mcp server from config")?;
            mcp::run(server, listen)?;
        }

        Commands::Start => {
            let config_path = cli
                .config
                .clone()
                .context("no config file provided (use --config or PODSEQ_CONFIG)")?;
            let config = Config::load(&config_path)?;

            // Runner::start() creates the tokio runtime and blocks the thread.
            let runtime_result =
                podseq_core::runtime::Runner::default().start(|context| async move {
                    match config.mode.as_str() {
                        "full" => start_full_node(config, context).await,
                        _ => start_sequencer(config, config_path, context).await,
                    }
                });

            runtime_result?;
        }
    }

    Ok(())
}

fn load_config(config_path: &Option<PathBuf>) -> Result<Config> {
    let path = config_path
        .as_ref()
        .context("no config file provided (use --config or PODSEQ_CONFIG)")?;
    Config::load(path)
}

/// Spawns the metrics HTTP server when `[metrics] enabled = true`.
///
/// Returns the optional join handle and the shared shutdown notifier. When
/// metrics are disabled, returns `(None, notify)` so the caller can still
/// call [`shutdown_metrics`] without branching.
fn start_metrics_endpoint(
    config: &Config,
    metrics: &Arc<metrics::PodseqMetrics>,
) -> Result<(
    Option<tokio::task::JoinHandle<()>>,
    Arc<tokio::sync::Notify>,
)> {
    let shutdown = Arc::new(tokio::sync::Notify::new());
    if !config.metrics.enabled {
        return Ok((None, shutdown));
    }
    let addr: std::net::SocketAddr = config
        .metrics
        .listen_addr
        .parse()
        .context("invalid metrics.listen_addr")?;
    let handle = tokio::spawn(metrics::serve(
        Arc::clone(metrics),
        addr,
        Arc::clone(&shutdown),
    ));
    Ok((Some(handle), shutdown))
}

/// Signals shutdown and awaits the metrics endpoint exit (best-effort).
async fn shutdown_metrics(
    handle: Option<tokio::task::JoinHandle<()>>,
    shutdown: Arc<tokio::sync::Notify>,
) {
    shutdown.notify_waiters();
    if let Some(handle) = handle {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
    }
}

/// Spawns the rate-limiting RPC proxy when `[rpc_proxy] enabled = true`.
///
/// Configuration errors abort startup: a mis-quoted rate or upstream must
/// not silently disable the only protection in front of the public RPC.
fn start_rpc_proxy(
    config: &Config,
    metrics: &Arc<metrics::PodseqMetrics>,
) -> Result<(
    Option<tokio::task::JoinHandle<()>>,
    Arc<tokio::sync::Notify>,
)> {
    let shutdown = Arc::new(tokio::sync::Notify::new());
    if !config.rpc_proxy.enabled {
        return Ok((None, shutdown));
    }
    let limits = rpc_proxy::RateLimits::from_config(
        config.rpc_proxy.requests_per_second,
        config.rpc_proxy.burst,
    )
    .map_err(anyhow::Error::msg)?;
    let addr: std::net::SocketAddr = config
        .rpc_proxy
        .listen_addr
        .parse()
        .context("invalid rpc_proxy.listen_addr")?;
    let state = rpc_proxy::ProxyState::new(
        limits,
        config.rpc_proxy.upstream.clone(),
        config.rpc_proxy.max_body_bytes,
        config.rpc_proxy.max_in_flight,
        config.rpc_proxy.trusted_proxies.clone(),
        Arc::clone(metrics),
    )
    .map_err(anyhow::Error::msg)?;
    let handle = tokio::spawn(rpc_proxy::serve(
        Arc::new(state),
        addr,
        Arc::clone(&shutdown),
    ));
    Ok((Some(handle), shutdown))
}

/// Signals shutdown and awaits the RPC proxy exit (best-effort).
async fn shutdown_rpc_proxy(
    handle: Option<tokio::task::JoinHandle<()>>,
    shutdown: Arc<tokio::sync::Notify>,
) {
    shutdown.notify_waiters();
    if let Some(handle) = handle {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
    }
}

/// Resolves the advertise target set from config, or explains why it is
/// disabled.
fn advertise_targets(
    config: &Config,
) -> Option<(podseq_sui::peers::PeerTargets, [u8; 32], String)> {
    let require = |label: &str, value: Option<&String>| match value {
        Some(v) if !v.trim().is_empty() => Some(v.trim().to_string()),
        _ => {
            info!(field = label, "p2p advertise disabled (missing config)");
            None
        }
    };
    let (Some(package), Some(registry), Some(dialable)) = (
        require(
            "sui.settlement_package_id",
            config.sui.settlement_package_id.as_ref(),
        ),
        require("sui.registry_id", config.sui.registry_id.as_ref()),
        require("p2p.dialable_addr", config.p2p.dialable_addr.as_ref()),
    ) else {
        return None;
    };

    let (package, registry) = match (
        podseq_sui::settlement::parse_address(&package, "sui.settlement_package_id"),
        podseq_sui::settlement::parse_address(&registry, "sui.registry_id"),
    ) {
        (Ok(package), Ok(registry)) => (package, registry),
        (Err(e), _) | (_, Err(e)) => {
            warn!(error = %e, "p2p advertise disabled (unparseable object id)");
            return None;
        }
    };

    let p2p_key_path = config.p2p.key_path.clone().unwrap_or_default();
    let pubkey = match podseq_p2p::read_pubkey_hex(std::path::Path::new(&p2p_key_path)) {
        Ok(hex) => {
            let mut pubkey = [0u8; 32];
            match hex::decode_to_slice(&hex, &mut pubkey) {
                Ok(()) => pubkey,
                Err(e) => {
                    warn!(error = %e, "p2p advertise disabled (malformed p2p identity)");
                    return None;
                }
            }
        }
        Err(e) => {
            warn!(error = %e, "p2p advertise disabled (no p2p identity)");
            return None;
        }
    };

    Some((
        podseq_sui::peers::PeerTargets { package, registry },
        pubkey,
        dialable,
    ))
}

/// Spawns the bounded-retry task publishing this node's p2p identity and
/// dialable address into the registry committee book. The key is read from
/// the settlement handle at publish time, so a rotation hot-swap never
/// strands the publish on the old authority.
fn spawn_advertise(
    rpc_url: String,
    settlement: std::sync::Arc<tokio::sync::Mutex<podseq_sui::SettlementSigner>>,
    targets: podseq_sui::peers::PeerTargets,
    pubkey: [u8; 32],
    addr: String,
) {
    tokio::spawn(async move {
        for attempt in 1..=5 {
            let key = settlement.lock().await.key().clone();
            match podseq_sui::peers::submit_publish_peer(&rpc_url, &key, &targets, pubkey, &addr)
                .await
            {
                Ok(()) => {
                    info!(
                        %addr,
                        "p2p identity published to the registry committee book"
                    );
                    return;
                }
                Err(e) => {
                    warn!(error = %e, attempt, "registry peer publish failed");
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        }
        warn!(
            "registry peer publish failed after 5 attempts; registry-admitting full nodes will not learn this node until it restarts"
        );
    });
}

/// Resolves the advertise target and spawns the bounded-retry publish task,
/// unless advertising is disabled or unresolvable from config.
fn maybe_spawn_advertise(
    config: &Config,
    settlement: &std::sync::Arc<tokio::sync::Mutex<podseq_sui::SettlementSigner>>,
) {
    if !config.p2p.advertise {
        return;
    }
    let Some((targets, pubkey, addr)) = advertise_targets(config) else {
        return;
    };
    spawn_advertise(
        config.sui.rpc_url.clone(),
        std::sync::Arc::clone(settlement),
        targets,
        pubkey,
        addr,
    );
}

/// Returns `None` when p2p is disabled (`no_p2p`).
async fn build_p2p(
    context: &podseq_core::runtime::Context,
    cfg: &ConfigP2p,
) -> Result<
    Option<(
        podseq_p2p::BlockBroadcaster,
        podseq_p2p::BlockReceiver,
        podseq_p2p::P2pNode,
    )>,
> {
    if cfg.no_p2p {
        warn!("p2p disabled in config (no_p2p = true)");
        return Ok(None);
    }

    let key_path = cfg
        .key_path
        .as_ref()
        .context("p2p key path is required (set p2p.key_path in config)")?;

    let p2p_config = podseq_p2p::P2pConfig {
        key_path: Some(key_path.clone()),
        listen_addr: cfg.listen_addr.parse()?,
        dialable_addr: cfg.dialable_addr.as_ref().map(|s| s.parse()).transpose()?,
        application_namespace: b"podseq-v1".to_vec(),
        bootstrap_peers: cfg
            .bootstrap_peers
            .iter()
            .map(|s| {
                let (hex, addr) = s
                    .split_once('@')
                    .with_context(|| format!("bootstrap peer missing '@' separator: {s}"))?;
                let addr = addr
                    .parse()
                    .with_context(|| format!("bootstrap peer addr invalid for {s}"))?;
                Ok((hex.to_string(), addr))
            })
            .collect::<Result<_>>()?,
        registry_admission: cfg.registry_admission,
        ..podseq_p2p::P2pConfig::default()
    };

    let node = podseq_p2p::P2pNode::new(&context.child("p2p"), &p2p_config)?;
    let bc = node.broadcaster();
    let rx = node.receiver();
    Ok(Some((bc, rx, node)))
}

async fn start_sequencer(
    mut config: Config,
    config_path: PathBuf,
    context: podseq_core::runtime::Context,
) -> Result<()> {
    info!(mode = "sequencer", "starting podseq node");

    let (broadcaster, _receiver, _p2p_node) = build_p2p(&context, &config.p2p)
        .await?
        .map(|(bc, rx, n)| (Some(bc), Some(rx), Some(n)))
        .unwrap_or((None, None, None));

    // Metrics: construct and optionally start the HTTP endpoint.
    let podseq_metrics = Arc::new(metrics::PodseqMetrics::new());
    let (metrics_handle, metrics_shutdown) = start_metrics_endpoint(&config, &podseq_metrics)?;
    let (proxy_handle, proxy_shutdown) = start_rpc_proxy(&config, &podseq_metrics)?;

    let signer_key_path = config
        .signer
        .key_path
        .clone()
        .context("signer key path is required (set signer.key_path in config)")?;

    let auth = podseq_engine::Auth::from_file(&config.reth.jwt_path)
        .with_context(|| format!("loading JWT from {}", config.reth.jwt_path.display()))?;
    let engine = podseq_engine::Engine::new(&config.reth.engine_url, auth)
        .context("building Reth Engine API client")?;

    let mut sui_client = podseq_sui::Client::new(podseq_sui::Config {
        publisher_url: config.walrus.publisher_url.clone(),
        aggregator_url: config.walrus.aggregator_url.clone(),
        epochs: config.walrus.epochs,
        sui_rpc_url: config.sui.rpc_url.clone(),
        publisher_auth_token: config.walrus.publisher_auth_token.clone(),
    })
    .context("building Sui-layer client")?;

    // Settlement: preflight, then attach to existing IDs or deploy on first start.
    settlement::preflight(
        &config.sui,
        (
            &config.sui.settlement_package_id,
            &config.sui.settler_cap_id,
            &config.sui.registry_id,
            &config.sui.inbox_id,
        ),
        &signer_key_path,
    )
    .await
    .context("settlement preflight failed")?;
    let settlement = settlement::setup_signer(&mut config, &config_path, &signer_key_path).await?;
    sui_client = sui_client.with_settlement(settlement);

    // Rotation handles: clone before the runner consumes the client, so the
    // watcher can hot-swap the shared signer and address snapshot.
    let settlement_handle = sui_client
        .settlement_handle()
        .context("settlement signer handle missing after attach")?;
    let sender_snapshot = sui_client
        .settlement_sender_handle()
        .context("settlement address snapshot missing after attach")?;
    let rotation_shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));

    // Gas watcher: balance gauges every cycle, and a reserve-funded top-up
    // when sui.reserve_key_path is configured.
    {
        let shutdown = Arc::clone(&metrics_shutdown);
        gas::spawn(
            &config,
            sui_client.clone(),
            Arc::clone(&podseq_metrics),
            shutdown,
        );
    }

    let genesis_hash = config
        .sequencer
        .genesis_hash
        .as_ref()
        .map(|h| h.parse::<alloy_primitives::B256>())
        .transpose()
        .context("invalid genesis_hash")?;

    // Force-inclusion inbox integration: `None` when no inbox is configured,
    // which leaves the runner's behavior unchanged.
    let carrier_signer =
        inbox::CarrierSigner::from_key_path(config.bridge.l2_carrier_key_path.as_deref())
            .context("loading the carrier key")?;
    let inbox = inbox::InboxIntegration::from_config(
        &config.sui,
        &config.reth.rpc_url,
        &config.data_dir,
        config.sequencer.block_time_ms,
        carrier_signer,
    )
    .context("building force-inclusion inbox integration")?;

    // The rotation watcher records every adopt in this shared cell; the
    // block signer reads it per block, so a rotation swaps block signing
    // with the settle/withdraw signers (K3: the header-carried signer key
    // must follow the chain's authorized authority).
    let adopted_key = podseq_sui::rotation::AdoptedKey::default();
    let block_signer = {
        let signer = podseq_core::Ed25519BlockSigner::from_suiprivkey_file(&signer_key_path)
            .context("loading signer key for block signing")?;
        info!(key = %signer_key_path.display(), "signer key loaded");
        info!(address = %signer.address(), "sequencer address (Sui, ed25519)");
        info!(pubkey = %signer.pub_key(), "sequencer pubkey (base64) => set this as signer.sequencer_pubkey on full nodes");
        Arc::new(block_signer::HotBlockSigner::new(
            signer.key().clone(),
            adopted_key.clone(),
        )) as Arc<dyn podseq_core::BlockSigner>
    };

    let runner = runner::Runner::new(
        engine,
        sui_client,
        block_signer,
        &config.sequencer,
        genesis_hash,
        &config.data_dir,
        broadcaster,
        config.walrus.batch_size_bytes,
        config.walrus.batch_flush_ms,
        inbox,
        Arc::clone(&podseq_metrics),
    )?;

    // Enshrined bridge relayer: runs concurrently with the production loop and is
    // deliberately NON-FATAL. The spawned task owns its own config copy and may
    // persist Sui object IDs to the config file independently of the runner.
    let sui_bridge_signer = Arc::new(tokio::sync::OnceCell::new());
    let bridge_handle = bridge::spawn(
        config.clone(),
        config_path.clone(),
        signer_key_path.clone(),
        Arc::clone(&podseq_metrics),
        Arc::clone(&sui_bridge_signer),
        adopted_key.clone(),
    );

    // Cap-rotation watcher: derives its role from chain state on every poll,
    // claims the staged key when the timelock elapses, swaps the running
    // signers in place, and retires the old key. Non-fatal like the relayer;
    // disabled without deployed contract IDs or a staged key.
    let rotation_handle = rotation::spawn(
        &config,
        std::sync::Arc::clone(&settlement_handle),
        sender_snapshot,
        sui_bridge_signer,
        adopted_key,
        Arc::clone(&rotation_shutdown),
    )
    .await;

    // Registry committee advertisement: publish this node's p2p identity
    // and dialable address into the on-chain peer book, so full nodes with
    // `registry_admission` learn the sequencer from chain state. The
    // publish is an idempotent upsert (K2 crash-safety); failures are
    // bounded-retried and then logged, never fatal to block production.
    maybe_spawn_advertise(&config, &settlement_handle);

    info!("starting sequencer loop (Ctrl+C to stop)");
    let result = runner.run().await;

    if let Some(handle) = rotation_handle {
        // An in-flight rotation step is an idempotent on-chain transition, so
        // dropping it is safe: the next boot re-derives the role from chain
        // state.
        rotation_shutdown.store(true, Ordering::SeqCst);
        handle.abort();
    }

    shutdown_rpc_proxy(proxy_handle, proxy_shutdown).await;
    shutdown_metrics(metrics_handle, metrics_shutdown).await;

    if let Some((mut handle, shutdown)) = bridge_handle {
        shutdown.store(true, Ordering::SeqCst);
        // Best-effort drain; mirrors the finalizer's bounded shutdown.
        match tokio::time::timeout(std::time::Duration::from_secs(10), &mut handle).await {
            Ok(Ok(())) => info!("bridge relayer stopped"),
            Ok(Err(e)) => warn!(error = %e, "bridge relayer task panicked"),
            Err(_) => {
                warn!("bridge relayer did not stop in time; aborting");
                handle.abort();
            }
        }
    }

    result
}

/// Splits the p2p handles into the sync receiver and, when registry
/// admission is on, the runtime admission handle.
async fn full_node_p2p_parts(
    context: &podseq_core::runtime::Context,
    config: &Config,
) -> Result<(
    Option<podseq_p2p::BlockReceiver>,
    Option<podseq_p2p::AdmissionHandle>,
)> {
    Ok(match build_p2p(context, &config.p2p).await? {
        Some((_bc, rx, node)) => {
            let admission = config.p2p.registry_admission.then(|| node.admission());
            (Some(rx), admission)
        }
        None => (None, None),
    })
}

async fn start_full_node(config: Config, context: podseq_core::runtime::Context) -> Result<()> {
    info!(mode = "full", "starting podseq node");

    // Metrics: construct and optionally start the HTTP endpoint.
    let podseq_metrics = Arc::new(metrics::PodseqMetrics::new());
    let (metrics_handle, metrics_shutdown) = start_metrics_endpoint(&config, &podseq_metrics)?;
    let (proxy_handle, proxy_shutdown) = start_rpc_proxy(&config, &podseq_metrics)?;

    let (receiver, admission_handle) = full_node_p2p_parts(&context, &config).await?;

    let auth = podseq_engine::Auth::from_file(&config.reth.jwt_path)
        .with_context(|| format!("loading JWT from {}", config.reth.jwt_path.display()))?;
    let engine = podseq_engine::Engine::new(&config.reth.engine_url, auth)
        .context("building Reth Engine API client")?;

    let sui_client = podseq_sui::Client::new(podseq_sui::Config {
        publisher_url: config.walrus.publisher_url.clone(),
        aggregator_url: config.walrus.aggregator_url.clone(),
        epochs: config.walrus.epochs,
        sui_rpc_url: config.sui.rpc_url.clone(),
        publisher_auth_token: config.walrus.publisher_auth_token.clone(),
    })
    .context("building Sui-layer client")?;

    let node = full_node::FullNode::new(
        engine,
        sui_client,
        &config,
        receiver,
        admission_handle,
        podseq_metrics,
    )?;
    info!("starting full node sync (Ctrl+C to stop)");
    let result = node.run().await;

    shutdown_rpc_proxy(proxy_handle, proxy_shutdown).await;
    shutdown_metrics(metrics_handle, metrics_shutdown).await;

    result
}

#[cfg(test)]
mod advertise_tests {
    use super::*;

    fn base_config() -> Config {
        Config::parse_str("[reth]\njwt_path = \"jwt.hex\"\n").unwrap()
    }

    fn with_key_file(config: &mut Config) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "podseq-advertise-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("p2p.key");
        podseq_p2p::load_or_generate_key(&key).unwrap();
        config.p2p.key_path = Some(key.display().to_string());
        key
    }

    #[test]
    fn resolves_targets_from_a_complete_config() {
        let mut config = base_config();
        config.sui.settlement_package_id =
            Some("0x0000000000000000000000000000000000000000000000000000000000000001".into());
        config.sui.registry_id =
            Some("0x0000000000000000000000000000000000000000000000000000000000000002".into());
        config.p2p.dialable_addr = Some("127.0.0.1:9000".into());
        with_key_file(&mut config);

        let (_targets, pubkey, addr) = advertise_targets(&config).unwrap();

        assert_eq!(addr, "127.0.0.1:9000");
        assert_eq!(pubkey.len(), 32);
    }

    #[test]
    fn a_missing_registry_id_disables_advertising() {
        let mut config = base_config();
        config.sui.settlement_package_id =
            Some("0x0000000000000000000000000000000000000000000000000000000000000001".into());
        config.p2p.dialable_addr = Some("127.0.0.1:9000".into());
        with_key_file(&mut config);

        assert!(advertise_targets(&config).is_none());
    }

    #[test]
    fn a_missing_dialable_addr_disables_advertising() {
        let mut config = base_config();
        config.sui.settlement_package_id =
            Some("0x0000000000000000000000000000000000000000000000000000000000000001".into());
        config.sui.registry_id =
            Some("0x0000000000000000000000000000000000000000000000000000000000000002".into());
        with_key_file(&mut config);

        assert!(advertise_targets(&config).is_none());
    }
}
