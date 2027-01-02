//! E2E harness.
//!
//! Two stacks:
//! - [` Stack`] — Reth only. Fast, deterministic, used by `engine_integration`.
//! - [`FullStack`] — Reth + the real `podseq` binary, talking public Sui and
//!   Walrus testnet. Requires a funded `sui.key` (CI secret `SUI_SIGNER_KEY`).
//!   Used by `full_stack` to verify the production binary produces blocks,
//!   includes user txs, settles on Sui, and posts retrievable blobs on Walrus.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use sui_crypto::ed25519::Ed25519PrivateKey;

pub mod drills;
pub mod faucet;
pub mod loadgen;
pub mod monitoring;
pub mod run_budget;
pub mod soak;
pub mod walrus;

/// Reth image tag pinned for reproducible CI runs.
pub const RETH_IMAGE: &str = "ghcr.io/paradigmxyz/reth:v2.7.0";

/// Prometheus image pinned to the same tag the production compose
/// (`docker-compose.yml`) and CI's promtool check use.
pub const PROMETHEUS_IMAGE: &str = "prom/prometheus:v3.17.0";

/// Polling interval when waiting for an endpoint to become reachable.
const POLL: Duration = Duration::from_millis(500);

/// Local ports the compose stack binds on the host.
pub struct Ports {
    pub rpc: u16,
    pub engine: u16,
}

impl Ports {
    pub fn rpc_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.rpc)
    }

    pub fn engine_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.engine)
    }
}

/// A running e2e stack. Dropping it tears everything down.
pub struct Stack {
    project: String,
    workdir: PathBuf,
    jwt_path: PathBuf,
    ports: Ports,
}

impl Stack {
    pub fn ports(&self) -> &Ports {
        &self.ports
    }

    pub fn jwt_path(&self) -> &Path {
        &self.jwt_path
    }

    /// Start a stack on the given host ports. Generates a fresh JWT secret and a
    /// one-shot compose file that points Reth at the workspace dev genesis.
    pub async fn start(rpc_port: u16, engine_port: u16) -> Result<Self> {
        let project = format!(
            "podseq-e2e-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        );
        let workdir = tempfile::tempdir()?.keep();

        // Shared Engine API JWT: 32 random bytes, hex-encoded.
        let jwt_path = workdir.join("jwt.hex");
        let secret = random_hex_32();
        std::fs::write(&jwt_path, &secret)?;

        let genesis_src = workspace_root().join("examples/reth-genesis.json");
        let genesis_dst = workdir.join("reth-genesis.json");
        std::fs::copy(&genesis_src, &genesis_dst)
            .with_context(|| format!("copying {}", genesis_src.display()))?;

        // Project name uniqueness guarantees isolation when several e2e shards run
        // concurrently on one CI runner. Volumes are scoped to the project and
        // removed on teardown.
        let compose = format!(
            r#"services:
  reth:
    image: {image}
    pull_policy: always
    command:
      - node
      - --chain=/genesis/reth-genesis.json
      - --authrpc.jwtsecret=/jwt/jwt.hex
      - --authrpc.addr=0.0.0.0
      - --authrpc.port=8551
      - --http
      - --http.addr=0.0.0.0
      - --http.port=8545
      - --http.api=eth,net,web3,debug,txpool,trace
      - --datadir=/data
      - --disable-discovery
      - --jit
      - --rpc-cache.cache-computed-bals
    ports:
      - "{rpc_port}:8545"
      - "{engine_port}:8551"
    volumes:
      # `:z` relabels the bind mounts for container access on SELinux hosts
      # (Fedora/RHEL); it is a no-op elsewhere.
      - ./jwt.hex:/jwt/jwt.hex:ro,z
      - ./reth-genesis.json:/genesis/reth-genesis.json:ro,z
    restart: "no"
"#,
            image = RETH_IMAGE,
            rpc_port = rpc_port,
            engine_port = engine_port,
        );
        std::fs::write(workdir.join("docker-compose.yml"), compose)?;

        compose_up(&project, &workdir).await?;

        let stack = Self {
            project,
            workdir,
            jwt_path,
            ports: Ports {
                rpc: rpc_port,
                engine: engine_port,
            },
        };

        stack.wait_ready().await?;
        Ok(stack)
    }

    /// Block until Reth answers `eth_blockNumber` on both RPC and Engine ports.
    pub async fn wait_ready(&self) -> Result<()> {
        wait_for_http_ok(&self.ports.rpc_url(), "eth_blockNumber").await?;
        wait_for_http_ok(&self.ports.engine_url(), "eth_blockNumber").await?;
        Ok(())
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        // Best-effort teardown; ignore failures so a leaked container never panics
        // the test thread on the way out.
        let _ = std::process::Command::new("docker")
            .args([
                "compose",
                "-p",
                &self.project,
                "down",
                "-v",
                "--remove-orphans",
            ])
            .current_dir(&self.workdir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = std::fs::remove_dir_all(&self.workdir);
    }
}

fn workspace_root() -> PathBuf {
    // CARGO_MANIFEST_DIR points at e2e/; the workspace root is its parent.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("e2e crate has a parent directory")
        .to_path_buf()
}

/// Formats the failure message for a `docker compose up` / `docker pull`
/// run: both streams, labeled. Compose v2 writes its errors to stdout, so a
/// stderr-only message reads as empty — exactly the blind spot the startup
/// annotations showed (2026-11-29: the annotation carried the bail line and
/// nothing after it).
fn compose_failure_message(what: &str, code: i32, stdout: &str, stderr: &str) -> String {
    let mut msg = format!("{what} failed ({code}):");
    if !stdout.trim().is_empty() {
        msg.push_str("\n--- stdout ---\n");
        msg.push_str(stdout.trim_end());
    }
    if !stderr.trim().is_empty() {
        msg.push_str("\n--- stderr ---\n");
        msg.push_str(stderr.trim_end());
    }
    msg
}

/// The images the full stack needs, in pull order (reth is the large one).
fn pull_plan() -> Vec<&'static str> {
    vec![RETH_IMAGE, walrus::WALRUS_IMAGE, PROMETHEUS_IMAGE]
}

/// Runs `docker pull` for each stack image ahead of `compose up`, so a
/// registry failure names itself in its own phase record with its own
/// captured output instead of dissolving into a slow `compose up` blob.
async fn pre_pull_images(project: &str, workdir: &Path) -> Result<()> {
    for image in pull_plan() {
        let output = tokio::process::Command::new("docker")
            .args(["pull", "--quiet", image])
            .current_dir(workdir)
            .output()
            .await
            .context("running docker pull")?;
        if !output.status.success() {
            let msg = compose_failure_message(
                &format!("docker pull {image}"),
                output.status.code().unwrap_or(-1),
                &String::from_utf8_lossy(&output.stdout),
                &String::from_utf8_lossy(&output.stderr),
            );
            let _ = write_evidence(&resolve_log_dir(project), "image-pull-output.txt", &msg);
            bail!("{msg}");
        }
    }
    Ok(())
}

/// Best-effort `docker compose ps -a` text for the evidence dir ("" when the
/// command itself fails).
fn compose_ps_all(project: &str, workdir: &Path) -> String {
    std::process::Command::new("docker")
        .args([
            "compose",
            "-p",
            project,
            "-f",
            "docker-compose.yml",
            "ps",
            "-a",
        ])
        .current_dir(workdir)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

async fn compose_up(project: &str, workdir: &Path) -> Result<()> {
    // `docker compose up` is detached; we then poll for readiness separately so a
    // slow image pull in CI does not look like a failure.
    let output = tokio::process::Command::new("docker")
        .args([
            "compose",
            "-p",
            project,
            "-f",
            "docker-compose.yml",
            "up",
            "-d",
            "--quiet-pull",
        ])
        .current_dir(workdir)
        .output()
        .await
        .context("running docker compose up")?;

    if !output.status.success() {
        let msg = compose_failure_message(
            "docker compose up",
            output.status.code().unwrap_or(-1),
            &String::from_utf8_lossy(&output.stdout),
            &String::from_utf8_lossy(&output.stderr),
        );
        let ps = compose_ps_all(project, workdir);
        let evidence = if ps.is_empty() {
            msg.clone()
        } else {
            format!("{msg}\n\n--- docker compose ps -a ---\n{ps}")
        };
        let _ = write_evidence(
            &resolve_log_dir(project),
            "compose-up-output.txt",
            &evidence,
        );
        bail!("{msg}");
    }
    Ok(())
}

/// Runs one read/write `docker compose` control command (`stop`, `start`,
/// `up … <services>`) against the stack's rendered compose file.
///
/// Same failure discipline as [`compose_up`]: both streams labeled into the
/// message, `ps -a` and the message into the evidence dir, compose logs
/// dumped. A control command that silently "succeeds" or fails blind is what
/// turns a drill red without a diagnosis.
async fn compose_control(
    project: &str,
    workdir: &Path,
    args: &[&str],
    what: &str,
    evidence_file: &str,
) -> Result<()> {
    let output = tokio::process::Command::new("docker")
        .args(["compose", "-p", project, "-f", "docker-compose.yml"])
        .args(args)
        .current_dir(workdir)
        .output()
        .await
        .with_context(|| format!("running {what}"))?;

    if !output.status.success() {
        let msg = compose_failure_message(
            what,
            output.status.code().unwrap_or(-1),
            &String::from_utf8_lossy(&output.stdout),
            &String::from_utf8_lossy(&output.stderr),
        );
        let ps = compose_ps_all(project, workdir);
        let evidence = if ps.is_empty() {
            msg.clone()
        } else {
            format!("{msg}\n\n--- docker compose ps -a ---\n{ps}")
        };
        let _ = write_evidence(&resolve_log_dir(project), evidence_file, &evidence);
        dump_compose_logs(project, workdir);
        bail!("{msg}");
    }
    Ok(())
}

async fn wait_for_http_ok(url: &str, method: &str) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()?;
    let deadline = std::time::Instant::now() + Duration::from_secs(300);
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": [],
    });

    loop {
        // Any HTTP response counts as ready: the Engine API answers unauthenticated
        // requests with 401, which still proves the server is listening. Connection
        // refused / timeout means Reth is not up yet.
        if client.post(url).json(&body).send().await.is_ok() {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            bail!("timeout waiting for {url} to answer {method}");
        }
        tokio::time::sleep(POLL).await;
    }
}

fn random_hex_32() -> String {
    let buf: [u8; 32] = rand::random();
    hex::encode(buf)
}

/// Extracts the podseq container's state from `docker compose ps --format
/// json` output. Compose >= 2.21 emits one JSON object per line whose machine
/// field is `State` ("running"/"exited"/...) — there is NO `Status` field in
/// the JSON (that name exists only in the pretty table); older compose
/// versions emitted the whole report as one array line, and some builds carry
/// a human `Status` ("Exited (70) 2 minutes ago") as a fallback. Returns the
/// first resolvable state, or `None` when nothing parses — callers treat
/// `None` as "unknown, keep polling", never as a verdict.
fn compose_ps_container_state(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let objects: Vec<serde_json::Value> = if line.starts_with('[') {
            match serde_json::from_str::<serde_json::Value>(line) {
                Ok(serde_json::Value::Array(items)) => items,
                _ => continue,
            }
        } else {
            match serde_json::from_str::<serde_json::Value>(line) {
                Ok(value) => vec![value],
                Err(_) => continue,
            }
        };
        for object in objects {
            if let Some(state) = object.get("State").and_then(|s| s.as_str()) {
                return Some(state.to_string());
            }
            if let Some(status) = object.get("Status").and_then(|s| s.as_str()) {
                return Some(status.to_string());
            }
        }
    }
    None
}

/// The exited verdict over a compose ps state string: matches the machine
/// form (`exited`) and the capitalized human form (`Exited (70) ...`) alike,
/// and never `running`/`restarting`/`created`.
fn state_is_exited(state: &str) -> bool {
    state.to_ascii_lowercase().starts_with("exited")
}

/// The full podseq stack: Reth + the real `podseq` binary + a self-hosted
/// Walrus daemon, talking public Sui and Walrus testnet. Bringing this up
/// requires a funded Sui key so podseq can settle; without one the test that
/// uses it skips itself.
///
/// The compose files are the production `docker-compose.yml` + testnet override.
/// Secrets are written to a temp dir and mounted read-only, so the repo's own
/// `docker/secrets/` is never touched.
pub struct FullStack {
    project: String,
    workdir: PathBuf,
    ports: Ports,
    /// Host port the in-stack Walrus daemon publishes on.
    walrus_port: u16,
    /// Path to the generated bridge relayer EVM key (32-byte secp256k1 hex).
    relayer_key_path: PathBuf,
    /// Path to the staged rotation key (suiprivkey) the watcher claims at the
    /// drill's re-requested timelock. Same path the sequencer's
    /// `sui.rotation_key_path` names.
    staged_key_path: PathBuf,
    /// Measured startup phases, written to the evidence dir on dump and on
    /// success, so a slow or timed-out CI run names where its time went.
    evidence: std::cell::RefCell<Vec<PhaseRecord>>,
}

impl FullStack {
    /// Writes a funded `sui.key` (from `SUI_SIGNER_KEY` env or `docker/secrets/sui.key`)
    /// into a temp workdir, renders the production compose files pointing at that
    /// workdir, and starts Reth + the Walrus daemon + podseq. Returns once all
    /// three answer HTTP.
    ///
    /// The Walrus daemon is funded before the stack starts: the operator key
    /// transfers the wallet's deficit in one PTB (its balance carries across
    /// runs, so the usual path needs no faucet), the faucet covers any
    /// remainder, then `walrus get-wal`'s exchange swap runs as our own PTB
    /// (see [`walrus`]).
    ///
    /// Errors if no funded key is available — the full-stack test requires one.
    pub async fn start(rpc_port: u16, engine_port: u16, walrus_port: u16) -> Result<Self> {
        let sui_key = sui_signer_key()?.ok_or_else(|| {
            anyhow::anyhow!("no funded Sui key found; set SUI_SIGNER_KEY or docker/secrets/sui.key")
        })?;

        let project = format!(
            "podseq-e2e-full-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        );
        let workdir = tempfile::tempdir()?.keep();

        // Mirror the layout the production compose expects: secrets/sui.key,
        // shared jwt file (bind-mounted), genesis mounted from repo.
        let secrets_dir = workdir.join("secrets");
        std::fs::create_dir_all(&secrets_dir)?;
        std::fs::write(secrets_dir.join("sui.key"), sui_key.as_bytes())?;

        let repo_root = workspace_root();

        // Production compose files live at the repo root. Bind-mount them into
        // the workdir so relative paths inside (./docker/secrets, ./examples/...)
        // resolve against the workdir, not the repo.
        std::fs::copy(
            repo_root.join("examples/reth-genesis.json"),
            workdir.join("reth-genesis.json"),
        )?;

        // Monitoring leg files: the committed rules file is the artifact under
        // test and mounts verbatim; the scrape config is rendered for this
        // stack's service names and metrics ports (relative paths must live in
        // the workdir for the bind mounts to resolve).
        std::fs::copy(
            repo_root.join("docker/prometheus-rules.yml"),
            workdir.join("prometheus-rules.yml"),
        )?;
        std::fs::write(workdir.join("prometheus.yml"), prometheus_scrape_config())?;

        // JWT secret generated in Rust (the shell `od | tr` pipeline is fragile
        // across `od` implementations and produced a 65-char key in CI once).
        std::fs::write(workdir.join("jwt.hex"), random_hex_32())?;

        // Bridge relayer EVM key: a fresh 32-byte secp256k1 scalar. podseq loads
        // it from `bridge.l2_relayer_key_path`; the test funds its address from
        // the genesis account and bootstraps the L2 bridge contracts with it.
        let relayer_signer = alloy_signer_local::PrivateKeySigner::random();
        let relayer_key_path = secrets_dir.join("relayer.key");
        std::fs::write(&relayer_key_path, hex::encode(relayer_signer.to_bytes().0))?;

        // Staged rotation key: the deterministic child of the funded operator
        // key under the drill's label (see `walrus::derive_run_wallet_scalar`).
        // A fresh random key every run sent its 2 SUI funding to the tempdir
        // grave every run; the derived key re-derives identically, so its
        // balance carries across runs and the drill's funding leg only tops
        // up the real spend. Each run still deploys a FRESH settlement
        // package, so the only cross-run state the address carries is its
        // balance. Written in suiprivkey form — `podseq_core::parse_signer_key`
        // reads the same formats a real deployment's `sui.rotation_key_path`
        // holds.
        let operator_key = podseq_sui::parse_signer_key(&sui_key)
            .map_err(|e| anyhow::anyhow!("parsing the funded Sui key: {e}"))?;
        let staged_key = Ed25519PrivateKey::new(walrus::derive_run_wallet_scalar(
            &operator_key,
            walrus::STAGED_ROTATION_KEY_LABEL,
        ));
        let staged_key_path = secrets_dir.join("staged.key");
        std::fs::write(
            &staged_key_path,
            staged_key.to_suiprivkey().expect("static key encoding"),
        )?;

        // Write a config for this run and bind-mount it into the podseq
        // container. Same flow as a real deployment: `podseq start --config
        // podseq.toml` against a TOML file. The Walrus leg points at the
        // in-stack daemon (see `walrus::prepare_wallet` below).
        let podseq_toml = format!(
            r#"mode = "sequencer"

[reth]
engine_url = "http://reth:8551"
rpc_url = "http://reth:8545"
jwt_path = "/jwt/jwt.hex"

{}

[sui]
rpc_url = "https://fullnode.testnet.sui.io:443"
# The rotation watcher claims this key at the drill's re-requested timelock
# and swaps the running signers to it (see run_rotation_drill).
rotation_key_path = "/secrets/staged.key"

[signer]
key_path = "/secrets/sui.key"

[sequencer]
block_time_ms = 5000

[metrics]
# The monitoring leg scrapes this endpoint over the compose network.
enabled = true
listen_addr = "0.0.0.0:9090"

[bridge]
enabled = true
l2_relayer_key_path = "/secrets/relayer.key"
l2_carrier_key_path = "/secrets/relayer.key"
"#,
            walrus::e2e_walrus_config()
        );
        std::fs::write(workdir.join("podseq.toml"), podseq_toml)?;

        // Self-hosted Walrus: generate the daemon wallet and its client
        // config before the compose file references them.
        let mut phases: Vec<PhaseRecord> = Vec::new();
        let timer = PhaseTimer::start("walrus-wallet-prep");
        let wallet = walrus::prepare_wallet(&workdir, &operator_key);
        phases.push(timer.finish());
        let (walrus_keystore, walrus_address) = early_failure(&project, &phases, wallet)
            .context("generating the walrus daemon wallet")?;
        let config_http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .build()?;
        let timer = PhaseTimer::start("walrus-client-config");
        let config = walrus::ensure_client_config(&workdir, &config_http).await;
        phases.push(timer.finish());
        early_failure(&project, &phases, config).context("writing the walrus client config")?;
        eprintln!(
            "e2e: walrus daemon wallet {walrus_address} (keystore {})",
            walrus_keystore.display()
        );

        // Compose: Reth + the Walrus daemon + podseq. podseq runs the real
        // binary against the bind-mounted TOML, talking public Sui testnet and
        // the in-stack Walrus daemon.
        let compose = format!(
            r#"services:
  reth:
    image: {reth_image}
    pull_policy: always
    command:
      - node
      - --chain=/genesis/reth-genesis.json
      - --authrpc.jwtsecret=/jwt/jwt.hex
      - --authrpc.addr=0.0.0.0
      - --authrpc.port=8551
      - --http
      - --http.addr=0.0.0.0
      - --http.port=8545
      - --http.api=eth,net,web3,debug,txpool,trace
      - --datadir=/data
      - --disable-discovery
      - --jit
      - --rpc-cache.cache-computed-bals
    ports:
      - "{rpc_port}:8545"
      - "{engine_port}:8551"
    volumes:
      # `:z` relabels the bind mounts for container access on SELinux hosts
      # (Fedora/RHEL); it is a no-op elsewhere.
      - ./jwt.hex:/jwt/jwt.hex:ro,z
      - reth-data:/data
      - ./reth-genesis.json:/genesis/reth-genesis.json:ro,z
    restart: "no"

{walrus_daemon}
  podseq:
    build:
      context: {context}
      dockerfile: Dockerfile
    image: podseq-e2e:{project}
    depends_on:
      reth:
        condition: service_started
      walrus:
        condition: service_healthy
    environment:
      RUST_LOG: "info,podseq=debug"
      # Relayer-kill drill: crash inside the release/persist window when the
      # burn with this nonce releases. Bridge.sol counts withdrawals from 1,
      # so the round trip's first burn is nonce 1 and the drill's is nonce 2.
      PODSEQ_BRIDGE_CRASH_WITHDRAW_NONCE: "2"
      # Mint-kill drill: crash inside the mint/persist window when the deposit
      # with this nonce mints. The vault's deposit_nonce counts from 0 and the
      # deposits before the mint drill are the round trip's (0) and the
      # relayer-kill drill's (1, 2), so the mint drill's armed deposit is 3.
      PODSEQ_BRIDGE_CRASH_MINT_NONCE: "3"
    volumes:
      - ./jwt.hex:/jwt/jwt.hex:ro,z
      - ./secrets:/secrets:ro,z
      - ./podseq.toml:/etc/podseq/podseq.toml:z
    restart: "no"

  # ---------------------------------------------------------------------------
  # The halt drill's full-node leg: a second Reth + a second podseq running
  # mode="full" against its own Reth, verifying from Sui + Walrus alone.
  # Profiled out of the base stack — the drill brings them up with
  # `up_full_node` after the sequencer has deployed and the config is known.
  # ---------------------------------------------------------------------------

  reth-full:
    image: {reth_image}
    pull_policy: always
    command:
      - node
      - --chain=/genesis/reth-genesis.json
      - --authrpc.jwtsecret=/jwt/jwt.hex
      - --authrpc.addr=0.0.0.0
      - --authrpc.port=8551
      - --http
      - --http.addr=0.0.0.0
      - --http.port=8545
      - --http.api=eth,net,web3,debug,txpool,trace
      - --datadir=/data
      - --disable-discovery
      - --jit
      - --rpc-cache.cache-computed-bals
    volumes:
      - ./jwt.hex:/jwt/jwt.hex:ro,z
      - reth-full-data:/data
      - ./reth-genesis.json:/genesis/reth-genesis.json:ro,z
    restart: "no"
    profiles: ["fullnode"]

  podseq-full:
    build:
      context: {context}
      dockerfile: Dockerfile
    image: podseq-e2e:{project}
    depends_on:
      reth-full:
        condition: service_started
    environment:
      RUST_LOG: "info,podseq=debug"
    volumes:
      - ./jwt.hex:/jwt/jwt.hex:ro,z
      - ./secrets:/secrets:ro,z
      - ./fullnode.toml:/etc/podseq/podseq.toml:z
    ports:
      - "{full_metrics_port}:9464"
    # A cold Reth may not answer the engine API the instant podseq-full
    # starts; retry the boot instead of racing it. A config bug would loop
    # visibly — the drill's timeouts dump these logs.
    restart: "on-failure"
    profiles: ["fullnode"]

  # ---------------------------------------------------------------------------
  # The monitoring leg: the committed alert ruleset evaluated against this
  # live stack. Scrapes the sequencer (podseq:9090) and, once the halt drill
  # brings the full-node leg up, the full node (podseq-full:9464); the rules
  # file is the committed docker/prometheus-rules.yml, mounted verbatim.
  # ---------------------------------------------------------------------------

  prometheus:
    image: {prometheus_image}
    command:
      - --config.file=/etc/prometheus/prometheus.yml
    ports:
      - "{prometheus_port}:9090"
    volumes:
      - ./prometheus.yml:/etc/prometheus/prometheus.yml:ro,z
      - ./prometheus-rules.yml:/etc/prometheus/prometheus-rules.yml:ro,z
    restart: "no"
    profiles: ["monitoring"]

volumes:
  reth-data:
  reth-full-data:
"#,
            full_metrics_port = FULL_NODE_METRICS_PORT,
            prometheus_image = PROMETHEUS_IMAGE,
            prometheus_port = PROMETHEUS_PORT,
            reth_image = RETH_IMAGE,
            rpc_port = rpc_port,
            engine_port = engine_port,
            walrus_daemon = walrus::daemon_service(walrus_port),
            context = repo_root.display(),
            project = project,
        );
        std::fs::write(workdir.join("docker-compose.yml"), compose)?;

        // Fund the daemon wallet before anything starts: faucet SUI to the
        // targets, then exchange WAL through our own swap PTB (see
        // `walrus::fund_wallet`). The daemon refuses to serve stores from an
        // empty wallet, and podseq's first DA flush is the first spend.
        let timer = PhaseTimer::start("walrus-funding");
        let funding = walrus::fund_wallet(
            &walrus_address,
            &walrus_keystore,
            "https://fullnode.testnet.sui.io:443",
            faucet::TESTNET_FAUCET,
            Some(&resolve_log_dir(&project)),
            Some(sui_key.as_str()),
        )
        .await;
        phases.push(timer.finish());
        early_failure(&project, &phases, funding).context("funding the walrus daemon wallet")?;

        let timer = PhaseTimer::start("image-pull");
        let pulled = pre_pull_images(&project, &workdir).await;
        phases.push(timer.finish());
        early_failure(&project, &phases, pulled).context("pulling the stack images")?;

        let timer = PhaseTimer::start("compose-up");
        let up = compose_up(&project, &workdir).await;
        phases.push(timer.finish());
        if up.is_err() {
            // Containers may exist even when `up` fails; their logs are the
            // only readable record (the FullStack, and dump_logs with it, is
            // not built yet).
            dump_compose_logs(&project, &workdir);
        }
        early_failure(&project, &phases, up)?;

        let stack = Self {
            project,
            workdir,
            ports: Ports {
                rpc: rpc_port,
                engine: engine_port,
            },
            walrus_port,
            relayer_key_path,
            staged_key_path,
            evidence: std::cell::RefCell::new(phases),
        };

        // Reth readiness is the gating signal; podseq may still be deploying
        // settlement (publishing the Move package takes real Sui gas).
        let timer = PhaseTimer::start("reth-rpc-ready");
        let rpc = wait_for_http_ok(&stack.ports.rpc_url(), "eth_blockNumber").await;
        stack.note_phase(timer.finish());
        if let Err(e) = rpc {
            stack.dump_logs();
            return Err(e);
        }
        let timer = PhaseTimer::start("reth-engine-ready");
        let engine = wait_for_http_ok(&stack.ports.engine_url(), "eth_blockNumber").await;
        stack.note_phase(timer.finish());
        if let Err(e) = engine {
            stack.dump_logs();
            return Err(e);
        }
        let timer = PhaseTimer::start("walrus-daemon-ready");
        let daemon = walrus::wait_for_daemon(&stack.walrus_url()).await;
        stack.note_phase(timer.finish());
        if let Err(e) = daemon {
            stack.dump_logs();
            return Err(e);
        }
        stack.write_phase_evidence();
        Ok(stack)
    }

    pub fn ports(&self) -> &Ports {
        &self.ports
    }

    /// Host URL of the in-stack Walrus daemon (publisher + aggregator).
    pub fn walrus_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.walrus_port)
    }

    /// Path to the podseq.toml in the workdir. Podseq writes deployed settlement
    /// IDs back here on first start.
    pub fn config_path(&self) -> std::path::PathBuf {
        self.workdir.join("podseq.toml")
    }

    /// Path to the generated bridge relayer EVM key (32-byte secp256k1 hex).
    pub fn relayer_key_path(&self) -> &Path {
        &self.relayer_key_path
    }

    /// Path to the staged rotation key (suiprivkey), mounted into the
    /// sequencer and named by its `sui.rotation_key_path`.
    pub fn staged_key_path(&self) -> &Path {
        &self.staged_key_path
    }

    /// Reads a `section.key` string from the config file podseq keeps updating.
    /// Returns `Ok(None)` when the field is absent or the file doesn't parse yet
    /// (e.g. before auto-deploy has written it back).
    pub fn read_config_string(&self, section: &str, key: &str) -> Result<Option<String>> {
        let path = self.config_path();
        read_toml_field(&path, section, key)
    }

    /// Returns the podseq container's machine state ("running"/"exited"/...),
    /// or `None` if `docker compose ps` fails, the output parses to nothing,
    /// or the container is absent. Used to fail fast when podseq crashes
    /// during startup instead of waiting out the full polling budget, and by
    /// the relayer-kill drill to observe the crash.
    fn podseq_state(&self) -> Option<String> {
        let out = std::process::Command::new("docker")
            .args([
                "compose",
                "-p",
                &self.project,
                "-f",
                "docker-compose.yml",
                "ps",
                "-a",
                "--format",
                "json",
                "podseq",
            ])
            .current_dir(&self.workdir)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        compose_ps_container_state(&String::from_utf8_lossy(&out.stdout))
    }

    /// True when the podseq container has stopped (exited). Lets the test bail
    /// early with logs instead of polling for minutes after a startup crash,
    /// and lets the relayer-kill drill observe the injector's exit.
    pub fn podseq_exited(&self) -> bool {
        self.podseq_state().is_some_and(|s| state_is_exited(&s))
    }

    /// Sets the podseq container's restart policy to `no` for the drill
    /// window. Called BEFORE the armed burn (the injector exits the process
    /// within seconds of the release confirming, and with the compose
    /// `unless-stopped` policy the auto-restart lands before any
    /// post-exit update could) — so this lists ALL container states
    /// (`-aq`): plain `-q` sees only running containers and, in the
    /// seconds-wide gap where podseq may already have exited, finds nothing.
    /// With the policy pinned the container stays exited — the crash window
    /// stays observable and the restarted relayer never re-persists the
    /// cursor ahead of the replay. Manual stop/start still works; restore is
    /// unnecessary because the harness tears the whole stack down after the
    /// drill.
    pub fn podseq_disable_restart(&self) -> Result<()> {
        let id = std::process::Command::new("docker")
            .args([
                "compose",
                "-p",
                &self.project,
                "-f",
                "docker-compose.yml",
                "ps",
                "-aq",
                "podseq",
            ])
            .current_dir(&self.workdir)
            .output()
            .context("running docker compose ps -q podseq")?;
        anyhow::ensure!(
            id.status.success(),
            "docker compose ps -q podseq failed: {}",
            String::from_utf8_lossy(&id.stderr)
        );
        let container = String::from_utf8_lossy(&id.stdout).trim().to_string();
        anyhow::ensure!(
            !container.is_empty(),
            "no podseq container found in project {}",
            self.project
        );
        let update = std::process::Command::new("docker")
            .args(["update", "--restart=no", &container])
            .output()
            .context("running docker update --restart=no")?;
        anyhow::ensure!(
            update.status.success(),
            "docker update --restart=no failed: {}",
            String::from_utf8_lossy(&update.stderr)
        );
        Ok(())
    }

    /// Writes the full-node leg's config (`fullnode.toml`) into the stack
    /// workdir. Called before [`Self::up_full_node`]: the container
    /// bind-mounts this path.
    pub fn write_full_node_config(&self, toml: &str) -> Result<()> {
        let path = self.workdir.join("fullnode.toml");
        std::fs::write(&path, toml)
            .with_context(|| format!("writing the full-node config {}", path.display()))
    }

    /// Brings up the full-node leg: `reth-full` and `podseq-full`, both under
    /// the "fullnode" profile so the base stack start never touches them.
    pub async fn up_full_node(&self) -> Result<()> {
        compose_control(
            &self.project,
            &self.workdir,
            &[
                // `--profile` is a top-level compose v2 flag: it must come
                // BEFORE the `up` subcommand, or compose rejects it
                // ("unknown flag: --profile" — seen on CI run 49950523569).
                "--profile",
                "fullnode",
                "up",
                "-d",
                "--quiet-pull",
                "reth-full",
                "podseq-full",
            ],
            "docker compose up fullnode leg",
            "compose-up-fullnode.txt",
        )
        .await
    }

    /// Brings up the monitoring leg: Prometheus under the "monitoring"
    /// profile, scraping the sequencer and, once the drill starts it, the
    /// full node. `--profile` is a top-level compose v2 flag: it must come
    /// BEFORE the `up` subcommand, or compose rejects it
    /// ("unknown flag: --profile" — seen on CI run 49950523569).
    pub async fn up_monitoring(&self) -> Result<()> {
        compose_control(
            &self.project,
            &self.workdir,
            &[
                "--profile",
                "monitoring",
                "up",
                "-d",
                "--quiet-pull",
                "prometheus",
            ],
            "docker compose up monitoring leg",
            "compose-up-monitoring.txt",
        )
        .await
    }

    /// Host URL of the monitoring leg's Prometheus (HTTP API v1 + UI).
    pub fn prometheus_url(&self) -> String {
        format!("http://127.0.0.1:{PROMETHEUS_PORT}")
    }

    /// Stops the sequencer container: the drill's deliberately misbehaving
    /// settle path. `stop` (not `kill`) so the node shuts down cleanly and
    /// persists the way a production halt would.
    pub async fn stop_sequencer(&self) -> Result<()> {
        compose_control(
            &self.project,
            &self.workdir,
            &["stop", "podseq"],
            "docker compose stop podseq",
            "compose-stop-podseq.txt",
        )
        .await
    }

    /// Starts the sequencer container again: crash recovery resuming from
    /// persisted state, the restart an operator performs.
    pub async fn start_sequencer(&self) -> Result<()> {
        compose_control(
            &self.project,
            &self.workdir,
            &["start", "podseq"],
            "docker compose start podseq",
            "compose-start-podseq.txt",
        )
        .await
    }

    /// Copies a file out of the podseq container (`docker compose cp`; works
    /// on a stopped container). The relayer-kill drill reads the bridge
    /// cursor file this way to prove the crash left it behind the burn log.
    pub fn copy_podseq_file_out(&self, container_path: &str, host_path: &Path) -> Result<()> {
        let out = std::process::Command::new("docker")
            .args([
                "compose",
                "-p",
                &self.project,
                "-f",
                "docker-compose.yml",
                "cp",
                &format!("podseq:{container_path}"),
            ])
            .arg(host_path)
            .current_dir(&self.workdir)
            .output()
            .context("running docker compose cp (container -> host)")?;
        if !out.status.success() {
            bail!(
                "docker compose cp out failed ({}): {}\n--- stderr ---\n{}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Ok(())
    }

    /// Copies a file into the podseq container (works on a stopped
    /// container). The relayer-kill drill drops the disarm marker this way
    /// before restarting, so the injector cannot crash the replay too.
    pub fn copy_podseq_file_in(&self, host_path: &Path, container_path: &str) -> Result<()> {
        let out = std::process::Command::new("docker")
            .args([
                "compose",
                "-p",
                &self.project,
                "-f",
                "docker-compose.yml",
                "cp",
            ])
            .arg(host_path)
            .arg(format!("podseq:{container_path}"))
            .current_dir(&self.workdir)
            .output()
            .context("running docker compose cp (host -> container)")?;
        if !out.status.success() {
            bail!(
                "docker compose cp in failed ({}): {}\n--- stderr ---\n{}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Ok(())
    }

    /// The full-node leg's metrics endpoint URL on the host.
    pub fn full_node_metrics_url(&self) -> String {
        format!("http://127.0.0.1:{FULL_NODE_METRICS_PORT}/metrics")
    }

    /// Compose logs for the drill's containers, for the evidence dir.
    pub fn halt_drill_logs(&self) -> String {
        let out = std::process::Command::new("docker")
            .args([
                "compose",
                "-p",
                &self.project,
                "-f",
                "docker-compose.yml",
                "logs",
                "--tail=400",
                "podseq",
                "podseq-full",
                "reth-full",
            ])
            .current_dir(&self.workdir)
            .output();
        match out {
            Ok(o) => format!(
                "{}\n--- stderr ---\n{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
            Err(e) => format!("could not capture drill logs: {e}"),
        }
    }

    /// Streams `docker compose logs podseq` until `predicate` returns true on the
    /// accumulated output, or `deadline` elapses.
    pub async fn wait_for_log<F: Fn(&str) -> bool>(
        &self,
        predicate: F,
        deadline: std::time::Instant,
    ) -> Result<()> {
        loop {
            let out = std::process::Command::new("docker")
                .args([
                    "compose",
                    "-p",
                    &self.project,
                    "-f",
                    "docker-compose.yml",
                    "logs",
                    "--tail=200",
                    "podseq",
                ])
                .current_dir(&self.workdir)
                .output()?;
            let text = String::from_utf8_lossy(&out.stdout);
            if text.lines().any(&predicate) {
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                anyhow::bail!("timeout waiting for podseq log line; last output:\n{text}");
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// Polls `docker compose logs podseq` and returns the first non-None value
    /// produced by `extract` over any log line, or errors at `deadline`.
    pub async fn extract_from_log<T, F>(
        &self,
        extract: F,
        deadline: std::time::Instant,
    ) -> Result<T>
    where
        F: Fn(&str) -> Option<T>,
        T: Clone,
    {
        loop {
            let out = std::process::Command::new("docker")
                .args([
                    "compose",
                    "-p",
                    &self.project,
                    "-f",
                    "docker-compose.yml",
                    "logs",
                    "--tail=200",
                    "podseq",
                ])
                .current_dir(&self.workdir)
                .output()?;
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if let Some(v) = extract(line) {
                    return Ok(v);
                }
            }
            if std::time::Instant::now() >= deadline {
                anyhow::bail!("extract_from_log: predicate never matched; last output:\n{text}");
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// The compose project name, for evidence-dir resolution by callers
    /// outside the crate (the failure paths in the integration tests).
    pub fn project_name(&self) -> &str {
        &self.project
    }

    /// Dumps all container logs to stderr. Called on startup failure (so the
    /// test's error output shows why the stack didn't come up) and on Drop
    /// when the test panics (so failures inside the test body leave evidence
    /// before the stack is torn down).
    pub fn dump_logs(&self) {
        dump_compose_logs(&self.project, &self.workdir);
        self.write_phase_evidence();
    }

    /// Records one measured startup phase.
    fn note_phase(&self, record: PhaseRecord) {
        self.evidence.borrow_mut().push(record);
    }

    /// The rendered phase records.
    fn evidence_text(&self) -> String {
        phase_summary(&self.evidence.borrow())
    }

    /// Writes the phase timings to the evidence dir; best-effort (evidence
    /// must never turn a healthy startup into a failed one).
    fn write_phase_evidence(&self) {
        let dir = resolve_log_dir(&self.project);
        match write_evidence(&dir, "phase-timing.txt", &self.evidence_text()) {
            Ok(()) => eprintln!("e2e: startup evidence in {}", dir.display()),
            Err(e) => eprintln!("e2e: could not write startup evidence: {e:#}"),
        }
    }
}

impl Drop for FullStack {
    fn drop(&mut self) {
        // Dump logs on panic so test-body failures leave evidence before teardown.
        if std::thread::panicking() {
            self.dump_logs();
            // The annotations channel (see `failure_annotation`) is the
            // anonymously retrievable record; the Drop path has no error
            // text, so it carries the phase summary only.
            let phases = self.evidence.borrow();
            println!(
                "{}",
                failure_annotation(&phases, "the test body panicked (see compose logs)")
            );
        }
        let _ = std::process::Command::new("docker")
            .args([
                "compose",
                "-p",
                &self.project,
                "down",
                "-v",
                "--remove-orphans",
            ])
            .current_dir(&self.workdir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = std::fs::remove_dir_all(&self.workdir);
    }
}

/// Returns the funded Sui signer key, preferring `SUI_SIGNER_KEY` (CI secret) and
/// falling back to `docker/secrets/sui.key` for local dev. `Ok(None)` means no
/// key is available.
pub fn sui_signer_key() -> Result<Option<String>> {
    if let Ok(k) = std::env::var("SUI_SIGNER_KEY") {
        let trimmed = k.trim();
        if !trimmed.is_empty() {
            return Ok(Some(trimmed.to_string()));
        }
    }
    let path = workspace_root().join("docker/secrets/sui.key");
    if path.is_file() {
        let s = std::fs::read_to_string(&path)?.trim().to_string();
        if !s.is_empty() {
            return Ok(Some(s));
        }
    }
    Ok(None)
}

/// Reads `section.key` as a string from a TOML file. Returns `Ok(None)` when the
/// file is missing, doesn't parse, or the field is absent.
fn read_toml_field(path: &Path, section: &str, key: &str) -> Result<Option<String>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return Ok(None),
    };
    let value: toml::Value = match toml::from_str(&text) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    let s = match value
        .get(section)
        .and_then(|s| s.get(key))
        .and_then(|v| v.as_str())
    {
        Some(s) => s,
        None => return Ok(None),
    };
    Ok(Some(s.to_string()))
}

/// Skips the test when docker is unavailable (e.g. `cargo test` on a host
/// without it). Exits the process because there is no per-test skip mechanism.
pub fn require_docker() {
    let available = std::process::Command::new("docker")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok();
    if !available {
        eprintln!("skipping: docker is not available");
        std::process::exit(0);
    }
}

/// Hardhat dev account funded by `examples/reth-genesis.json`.
pub const GENESIS_PKEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
pub const GENESIS_ADDRESS: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

/// BridgeFactory predeploy (genesis-planted bytecode, see `solidity/`).
pub const BRIDGE_FACTORY: &str = "0x4200000000000000000000000000000000000010";
/// Predeployed canonical SUI Bridge token (genesis-planted bytecode).
pub const BRIDGE_TOKEN_PREDEPLOY: &str = "0x4200000000000000000000000000000000000011";

/// Genesis-planted forced-inclusion carrier (`solidity/src/Carrier.sol`).
pub const CARRIER_PREDEPLOY: &str = "0x4200000000000000000000000000000000000012";

/// Hand-rolled ABI encoding for the predeployed bridge contracts. Deliberately
/// independent of the production `sol!` types so test calldata is a second
/// implementation, not a shared one.
pub mod abi {
    use alloy_primitives::{keccak256, Address, U256};
    use anyhow::Result;

    /// Function selector: the first 4 bytes of keccak256 of the signature.
    pub fn selector(signature: &[u8]) -> Vec<u8> {
        keccak256(signature).0[..4].to_vec()
    }

    /// A 32-byte big-endian argument word.
    pub fn abi_word(v: U256) -> [u8; 32] {
        v.to_be_bytes()
    }

    /// Appends an ABI-encoded `string` to `out` (length word + padded bytes).
    pub fn push_string(out: &mut Vec<u8>, s: &str) {
        let bytes = s.as_bytes();
        let padded_len = bytes.len().div_ceil(32) * 32;
        out.extend_from_slice(&abi_word(U256::from(bytes.len())));
        out.extend_from_slice(bytes);
        out.resize(out.len() + (padded_len - bytes.len()), 0);
    }

    /// Appends a right-aligned `address` word to `out`.
    pub fn push_address(out: &mut Vec<u8>, addr: Address) {
        let mut word = [0u8; 32];
        word[12..].copy_from_slice(addr.as_ref());
        out.extend_from_slice(&word);
    }

    /// ABI-encodes `initialize(address)` (BridgeFactory).
    pub fn encode_factory_initialize(relayer: Address) -> Vec<u8> {
        let mut out = selector(b"initialize(address)");
        push_address(&mut out, relayer);
        out
    }

    /// ABI-encodes `initialize(string,string,string,address)` (Bridge token).
    pub fn encode_bridge_initialize(
        name: &str,
        symbol: &str,
        coin_type: &str,
        relayer: Address,
    ) -> Vec<u8> {
        let mut out = selector(b"initialize(string,string,string,address)");
        // Head: 3 string offsets + 1 static address = 4 words.
        let mut dynamic = Vec::new();
        let mut offset = 4 * 32;
        for s in [name, symbol, coin_type] {
            out.extend_from_slice(&abi_word(U256::from(offset)));
            let bytes = s.as_bytes();
            let padded_len = bytes.len().div_ceil(32) * 32;
            dynamic.extend_from_slice(&abi_word(U256::from(bytes.len())));
            dynamic.extend_from_slice(bytes);
            dynamic.resize(dynamic.len() + (padded_len - bytes.len()), 0);
            offset += 32 + padded_len;
        }
        push_address(&mut out, relayer);
        out.extend_from_slice(&dynamic);
        out
    }

    /// ABI-encodes `adoptBridge(string,address)`.
    pub fn encode_adopt_bridge(coin_type: &str, token: Address) -> Vec<u8> {
        let mut out = selector(b"adoptBridge(string,address)");
        // Head: string offset + the static address word.
        out.extend_from_slice(&abi_word(U256::from(32 + 32)));
        push_address(&mut out, token);
        push_string(&mut out, coin_type);
        out
    }

    /// ABI-encodes `createBridge(string,string,string)`.
    pub fn encode_create_bridge(name: &str, symbol: &str, coin_type: &str) -> Vec<u8> {
        let mut out = selector(b"createBridge(string,string,string)");
        let mut dynamic = Vec::new();
        let mut offset = 3 * 32;
        for s in [name, symbol, coin_type] {
            out.extend_from_slice(&abi_word(U256::from(offset)));
            let bytes = s.as_bytes();
            let padded_len = bytes.len().div_ceil(32) * 32;
            dynamic.extend_from_slice(&abi_word(U256::from(bytes.len())));
            dynamic.extend_from_slice(bytes);
            dynamic.resize(dynamic.len() + (padded_len - bytes.len()), 0);
            offset += 32 + padded_len;
        }
        out.extend_from_slice(&dynamic);
        out
    }

    /// ABI-encodes `mint(address,uint256,uint64)`.
    pub fn encode_mint(recipient: Address, amount: u64, nonce: u64) -> Vec<u8> {
        let mut out = selector(b"mint(address,uint256,uint64)");
        push_address(&mut out, recipient);
        out.extend_from_slice(&abi_word(U256::from(amount)));
        out.extend_from_slice(&abi_word(U256::from(nonce)));
        out
    }

    /// ABI-encodes `initiateWithdrawal(bytes32,uint256)`.
    pub fn encode_initiate_withdrawal(sui_recipient: [u8; 32], amount: u64) -> Vec<u8> {
        let mut out = selector(b"initiateWithdrawal(bytes32,uint256)");
        out.extend_from_slice(&sui_recipient);
        out.extend_from_slice(&abi_word(U256::from(amount)));
        out
    }

    /// Calldata for a one-string-argument call with signature `sig`
    /// (e.g. `tokenFor(string)`).
    pub fn one_string(arg: &str, sig: &[u8]) -> Vec<u8> {
        let mut out = selector(sig);
        out.extend_from_slice(&abi_word(U256::from(32)));
        push_string(&mut out, arg);
        out
    }

    /// Reads the low-order 8 bytes of a 32-byte big-endian word.
    pub fn word_len(word: &[u8; 32]) -> usize {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&word[24..]);
        u64::from_be_bytes(arr) as usize
    }

    /// Decodes an ABI `string` located at `len_offset` (the length word's
    /// position: 32 for a plain `string` return, 36 for `Error(string)`).
    pub fn decode_abi_string_at(bytes: &[u8], len_offset: usize) -> Result<String> {
        use anyhow::Context;
        anyhow::ensure!(
            bytes.len() >= len_offset + 32,
            "abi string return too short"
        );
        let len_word: [u8; 32] = bytes[len_offset..len_offset + 32]
            .try_into()
            .expect("checked length above");
        let len = word_len(&len_word);
        let data_pos = len_offset + 32;
        let end = data_pos
            .checked_add(len)
            .context("abi string length overruns usize")?;
        anyhow::ensure!(end <= bytes.len(), "abi string length overruns buffer");
        Ok(String::from_utf8_lossy(&bytes[data_pos..end]).to_string())
    }

    /// Decodes a Solidity `Error(string)` revert payload from an `eth_call`
    /// result; returns the raw hex when it is not one.
    pub fn decode_revert_string(hex_result: &str) -> String {
        let bytes = match hex::decode(hex_result.trim_start_matches("0x")) {
            Ok(b) => b,
            Err(_) => return hex_result.to_string(),
        };
        decode_abi_string_at(&bytes, 36).unwrap_or_else(|_| hex_result.to_string())
    }
}

/// L2-side decode of the carrier predeploy's `Carried` event, so the carrier
/// drill can verify the exact submitted bytes were recorded on the L2.
///
/// The event is `Carried(uint256 indexed nonce, bytes data)`: the nonce rides
/// in `topics`, and `data` is the ABI encoding of the tuple `(bytes)` — a
/// 32-byte offset word (0x20 for this event's single dynamic argument), a
/// 32-byte length word, the payload, right-padding. The 2026-12-13 scheduled
/// e2e run failed its first-ever carrier drill because the decoder read event
/// data as a bare `bytes` argument ([length][payload]) and so consumed the
/// offset word's low byte as the length.
pub mod carrier {
    /// `keccak256("Carried(uint256,bytes)")` — topic0 of the event. Pinned by
    /// a unit test against alloy's `keccak256`.
    pub const CARRIED_EVENT_TOPIC: &str =
        "0x336c13d9a592714de1d90d893e0554c103e6e4663fda044826a04e4b7069551d";

    /// True when `data_hex` ABI-decodes, as the `Carried` event's data tuple
    /// `(bytes)`, to exactly `expected`. Strict on the tuple shape: the offset
    /// word must be 0x20, the payload must sit at word 2, and its length must
    /// equal `expected`.
    pub fn carried_log_data_matches(data_hex: &str, expected: &[u8]) -> bool {
        let Ok(bytes) = hex::decode(data_hex.trim_start_matches("0x")) else {
            return false;
        };
        let Some(head) = bytes.get(..64) else {
            return false;
        };
        // Word 0: the payload-section offset — 0x20 for this event's single
        // dynamic argument. Its presence is what makes event data a tuple
        // encoding rather than a bare `bytes` argument.
        if head[..31].iter().any(|&b| b != 0) || head[31] != 32 {
            return false;
        }
        let Some(len_bytes) = head[56..64].try_into().ok() else {
            return false;
        };
        let len = u64::from_be_bytes(len_bytes) as usize;
        let Some(payload) = bytes.get(64..64usize.saturating_add(len)) else {
            return false;
        };
        payload == expected
    }

    /// Classifies one `eth_getLogs` entry against the expected carried bytes:
    /// `(data_matched, is_carried_topic)`. Entries that are not
    /// `Carried`-topic logs at all report `(false, false)` — the drill counts
    /// only Carried-topic logs against its data expectations.
    pub fn carried_log_entry_matches(entry: &serde_json::Value, expected: &[u8]) -> (bool, bool) {
        let Some(topic0) = entry
            .get("topics")
            .and_then(|t| t.get(0))
            .and_then(|t| t.as_str())
        else {
            return (false, false);
        };
        if !topic0.eq_ignore_ascii_case(CARRIED_EVENT_TOPIC) {
            return (false, false);
        }
        let matched = entry
            .get("data")
            .and_then(|d| d.as_str())
            .is_some_and(|d| carried_log_data_matches(d, expected));
        (matched, true)
    }
}

/// Minimal JSON-RPC client for the L2 (Reth) HTTP endpoint.
pub mod eth {
    use alloy_primitives::{Address, U256};
    use anyhow::{bail, Context, Result};

    /// Posts a JSON-RPC request and returns the `result` field.
    pub async fn rpc_call<T: serde::de::DeserializeOwned>(
        http: &reqwest::Client,
        rpc_url: &str,
        method: &str,
        params: Vec<serde_json::Value>,
    ) -> Result<T> {
        let resp: serde_json::Value = http
            .post(rpc_url)
            .json(&serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": method, "params": params
            }))
            .send()
            .await?
            .json()
            .await?;
        if let Some(error) = resp.get("error") {
            bail!("rpc {method} error: {error}");
        }
        Ok(serde_json::from_value(resp["result"].clone())?)
    }

    pub async fn eth_chain_id(http: &reqwest::Client, rpc_url: &str) -> Result<u64> {
        let s: String = rpc_call(http, rpc_url, "eth_chainId", vec![]).await?;
        Ok(u64::from_str_radix(s.trim_start_matches("0x"), 16)?)
    }

    pub async fn eth_block_number(http: &reqwest::Client, rpc_url: &str) -> Result<u64> {
        let s: String = rpc_call(http, rpc_url, "eth_blockNumber", vec![]).await?;
        Ok(u64::from_str_radix(s.trim_start_matches("0x"), 16)?)
    }

    pub async fn eth_get_transaction_count(
        http: &reqwest::Client,
        rpc_url: &str,
        address: Address,
    ) -> Result<u64> {
        let s: String = rpc_call(
            http,
            rpc_url,
            "eth_getTransactionCount",
            vec![address.to_checksum(None).into(), "pending".into()],
        )
        .await?;
        Ok(u64::from_str_radix(s.trim_start_matches("0x"), 16)?)
    }

    pub async fn eth_gas_price(http: &reqwest::Client, rpc_url: &str) -> Result<u128> {
        let s: String = rpc_call(http, rpc_url, "eth_gasPrice", vec![]).await?;
        Ok(u128::from_str_radix(s.trim_start_matches("0x"), 16)?)
    }

    /// eth_call with full calldata, returning the raw decoded return bytes.
    pub async fn eth_call_raw(
        http: &reqwest::Client,
        rpc_url: &str,
        to: &str,
        calldata: &[u8],
    ) -> Result<Vec<u8>> {
        let to_addr: Address = to.parse().context("eth_call to is not an address")?;
        let resp: serde_json::Value = http
            .post(rpc_url)
            .json(&serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "eth_call",
                "params": [{ "to": format!("{to_addr:?}"),
                             "data": format!("0x{}", hex::encode(calldata)) }, "latest"],
            }))
            .send()
            .await?
            .json()
            .await?;
        if let Some(error) = resp.get("error") {
            bail!("eth_call error: {error}");
        }
        let hex = resp.get("result").and_then(|v| v.as_str()).unwrap_or("0x");
        Ok(hex::decode(hex.trim_start_matches("0x"))?)
    }

    /// eth_call returning a bool (e.g. `initialized()`).
    pub async fn eth_call_bool(
        http: &reqwest::Client,
        rpc_url: &str,
        to: &str,
        calldata: &[u8],
    ) -> Result<bool> {
        let bytes = eth_call_raw(http, rpc_url, to, calldata).await?;
        Ok(bytes.last().is_some_and(|b| *b != 0))
    }

    /// eth_call returning an address (e.g. `relayer()`).
    pub async fn eth_call_address(
        http: &reqwest::Client,
        rpc_url: &str,
        to: &str,
        calldata: &[u8],
    ) -> Result<Address> {
        let bytes = eth_call_raw(http, rpc_url, to, calldata).await?;
        anyhow::ensure!(bytes.len() >= 32, "eth_call address return too short");
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&bytes[12..32]);
        Ok(Address::from(addr))
    }

    /// Runtime bytecode at `to` (empty when no contract is deployed).
    pub async fn eth_get_code(http: &reqwest::Client, rpc_url: &str, to: &str) -> Result<Vec<u8>> {
        let to_addr: Address = to.parse().context("eth_getCode to is not an address")?;
        let resp: serde_json::Value = http
            .post(rpc_url)
            .json(&serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "eth_getCode",
                "params": [format!("{to_addr:?}"), "latest"],
            }))
            .send()
            .await?
            .json()
            .await?;
        if let Some(error) = resp.get("error") {
            bail!("eth_getCode error: {error}");
        }
        let hex = resp.get("result").and_then(|v| v.as_str()).unwrap_or("0x");
        Ok(hex::decode(hex.trim_start_matches("0x"))?)
    }

    /// `balanceOf(address)` via eth_call, checked to fit a u64.
    pub async fn eth_balance_of(
        http: &reqwest::Client,
        rpc_url: &str,
        token: &str,
        holder: &str,
    ) -> Result<u64> {
        let mut calldata = super::abi::selector(b"balanceOf(address)");
        let holder_addr: Address = holder
            .parse()
            .context("balanceOf holder is not an address")?;
        let mut word = [0u8; 32];
        word[12..].copy_from_slice(holder_addr.as_ref());
        calldata.extend_from_slice(&word);
        let bytes = eth_call_raw(http, rpc_url, token, &calldata).await?;
        anyhow::ensure!(bytes.len() >= 32, "balanceOf return too short");
        let amount = U256::from_be_slice(&bytes[..32]);
        anyhow::ensure!(amount <= U256::from(u64::MAX), "balance overflows u64");
        Ok(amount.to::<u64>())
    }

    /// Number of logs with `topic0` emitted by `address` chain-wide.
    pub async fn eth_get_logs(
        http: &reqwest::Client,
        rpc_url: &str,
        address: &str,
        topic0: &str,
    ) -> Result<usize> {
        let to: Address = address
            .parse()
            .context("eth_getLogs address is not an address")?;
        let resp: serde_json::Value = http
            .post(rpc_url)
            .json(&serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "eth_getLogs",
                "params": [{
                    "address": format!("{to:?}"),
                    "fromBlock": "0x0",
                    "toBlock": "latest",
                    "topics": [topic0],
                }],
            }))
            .send()
            .await?
            .json()
            .await?;
        if let Some(error) = resp.get("error") {
            bail!("eth_getLogs error: {error}");
        }
        Ok(resp["result"].as_array().map(|a| a.len()).unwrap_or(0))
    }
}

// --- startup evidence: phase timings + retrievable log files ---

/// One measured phase of `FullStack::start`, rendered into `phase-timing.txt`
/// so a slow or timed-out CI run names where its 30 (now 60) minutes went.
#[derive(Debug, Clone, PartialEq)]
pub struct PhaseRecord {
    pub name: &'static str,
    pub elapsed_secs: u64,
}

impl PhaseRecord {
    /// The `"<name>: <n>s"` line written to the evidence file.
    pub fn summary(&self) -> String {
        format!("{}: {}s", self.name, self.elapsed_secs)
    }
}

/// Renders phase records as the `phase-timing.txt` content: one line each.
pub fn phase_summary(records: &[PhaseRecord]) -> String {
    let mut text = String::new();
    for record in records {
        text.push_str(&record.summary());
        text.push('\n');
    }
    text
}

/// Budget for the FIRST settlement wait of a full-stack run.
///
/// The DA publisher retries forever with capped backoff, so a walrus-side
/// store window heals on its own; the harness's first-settle wait is the only
/// ceiling, and walrus testnet's documented node event lag (`the blob has not
/// been registered or has already expired` storms; docs.wal.app
/// troubleshooting: "wait a few minutes") outlasts a 5-minute budget — the
/// 2026-12-11 scheduled run's storm ran past 3 minutes with the registration
/// verifiably on-chain. 15 minutes covers such a window; a healthy run
/// settles in ~2 minutes, so the cost lands only on genuinely dead runs
/// (e2e-full's job ceiling is 60 minutes, with ~25 spent before this wait).
pub const SETTLE_FIRST_WAIT: std::time::Duration = std::time::Duration::from_secs(900);

/// One-line DA-leg summary from the dumped compose logs, for failure
/// messages: how many `DA batch publish failed` lines the node logged and
/// what the last one said. `None` when the logs hold no such line or no
/// compose-logs.txt exists (nothing dumped yet). Single-line and bounded —
/// the workflow-annotation channel drops everything after the first newline
/// and truncates mid-line.
pub fn da_leg_summary(evidence_dir: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(evidence_dir.join("compose-logs.txt")).ok()?;
    let failures: Vec<&str> = raw
        .lines()
        .filter(|line| line.contains("DA batch publish failed"))
        .collect();
    let last = failures.last()?;
    let mut summary = format!("DA publish failing: {} error(s) logged", failures.len());
    let tail = last.trim();
    let start = tail.len().saturating_sub(140);
    summary.push_str("; last: ");
    summary.push_str(&tail[start..]);
    Some(summary)
}

/// Directory where startup evidence is written. The default lives OUTSIDE the
/// stack workdir on purpose — `Drop` deletes the workdir — and CI uploads the
/// directory as a job artifact. Override with `PODSEQ_E2E_LOG_DIR`.
pub fn resolve_log_dir(project: &str) -> PathBuf {
    resolve_log_dir_with(project, std::env::var_os("PODSEQ_E2E_LOG_DIR").as_deref())
}

/// Compile-time anchor: this crate's dir, whose parent is the repo root. The
/// evidence dir anchors there so the default never depends on cargo's
/// test-process cwd and matches the CI artifact path exactly.
const E2E_CRATE_DIR: &str = env!("CARGO_MANIFEST_DIR");

/// Pure core of [`resolve_log_dir`]: `override_dir` wins when present, else
/// `<repo root>/e2e-logs/<project>` (next to the e2e crate).
fn resolve_log_dir_with(project: &str, override_dir: Option<&std::ffi::OsStr>) -> PathBuf {
    match override_dir {
        Some(dir) => PathBuf::from(dir).join(project),
        None => Path::new(E2E_CRATE_DIR)
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("e2e-logs")
            .join(project),
    }
}

/// Writes one UTF-8 evidence file into `dir` (created), used for compose logs
/// and phase timings so CI artifacts carry them.
pub fn write_evidence(dir: &Path, file: &str, content: &str) -> Result<()> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("creating the evidence dir {}", dir.display()))?;
    std::fs::write(dir.join(file), content)
        .with_context(|| format!("writing evidence file {}", dir.join(file).display()))?;
    Ok(())
}

/// Host port the full-node leg publishes its Prometheus endpoint on. Spaced
/// from the other stack ports (rpc 18745, engine 18751, walrus 18761) so a
/// concurrent stack cannot collide.
pub const FULL_NODE_METRICS_PORT: u16 = 18781;

/// Host port the monitoring leg's Prometheus publishes its API and UI on,
/// spaced from the other stack ports for the same reason.
pub const PROMETHEUS_PORT: u16 = 18791;

/// Extracts a gauge sample from Prometheus text-exposition output.
///
/// Returns the value of the LAST `name <value>` line — a polled snapshot
/// yields the current sample — or `None` when the metric is absent. Names
/// match exactly: `podseq_deadline_status` must not match
/// `podseq_deadline_status_total`.
pub fn parse_prom_gauge(text: &str, name: &str) -> Option<i64> {
    let prefix = format!("{name} ");
    text.lines()
        .filter(|line| line.starts_with(&prefix))
        .filter_map(|line| line[prefix.len()..].split_whitespace().next())
        .filter_map(|value| value.parse::<f64>().ok())
        .next_back()
        .map(|v| v as i64)
}

/// Renders the e2e Prometheus scrape config: the production cadence and rule
/// mount (`docker/prometheus.yml`), pointed at this stack's service names —
/// the sequencer's endpoint (`podseq:9090`, the production default port) and
/// the halt drill's full node (`podseq-full:9464`, the port the drill's
/// config binds). The full-node target reads `down` until the drill brings
/// that leg up; Prometheus treats a not-yet-created service exactly that way.
#[must_use]
pub fn prometheus_scrape_config() -> &'static str {
    r#"global:
  scrape_interval: 15s
  evaluation_interval: 15s

rule_files:
  - /etc/prometheus/prometheus-rules.yml

scrape_configs:
  - job_name: podseq
    static_configs:
      - targets: ["podseq:9090", "podseq-full:9464"]
"#
}

/// Renders the full-node config TOML the halt drill runs.
///
/// The node verifies from Sui + Walrus alone: no signer key, no P2P, and the
/// deadline monitor enabled via `sui.inbox_id`. `mode` must stay a top-level
/// key ahead of any section header — inside a section it would land under
/// that section's table and be silently ignored.
pub fn full_node_config_toml(
    walrus_cfg: &str,
    sui_rpc: &str,
    package_id: &str,
    registry_id: &str,
    inbox_id: &str,
    sequencer_pubkey: &str,
) -> String {
    format!(
        r#"# Full-node config rendered by the halt drill. `mode` stays a top-level
# key, ahead of every section header, so serde does not file it under the
# last table and ignore it.
mode = "full"

[reth]
engine_url = "http://reth-full:8551"
rpc_url = "http://reth-full:8545"
jwt_path = "/jwt/jwt.hex"

{walrus_cfg}
[sui]
rpc_url = "{sui_rpc}"
settlement_package_id = "{package_id}"
registry_id = "{registry_id}"
inbox_id = "{inbox_id}"

[signer]
# The sequencer's public key, not a private key: full nodes verify.
sequencer_pubkey = "{sequencer_pubkey}"

[sequencer]
# The deadline monitor rides the sync ticker; 2 s keeps the verdict fresh.
block_time_ms = 2000

[p2p]
no_p2p = true

[metrics]
enabled = true
listen_addr = "0.0.0.0:9464"
"#,
        walrus_cfg = walrus_cfg,
        sui_rpc = sui_rpc,
        package_id = package_id,
        registry_id = registry_id,
        inbox_id = inbox_id,
        sequencer_pubkey = sequencer_pubkey,
    )
}

/// Times one startup phase; the record survives even when the phase fails, so
/// the evidence file names where the wall-clock went.
pub struct PhaseTimer {
    name: &'static str,
    started: std::time::Instant,
}

impl PhaseTimer {
    /// Starts timing `name`, announcing it on stderr.
    pub fn start(name: &'static str) -> Self {
        eprintln!("e2e: phase {name} started");
        Self {
            name,
            started: std::time::Instant::now(),
        }
    }

    /// Finishes the phase, returning its measured record.
    pub fn finish(self) -> PhaseRecord {
        PhaseRecord {
            name: self.name,
            elapsed_secs: self.started.elapsed().as_secs(),
        }
    }
}

/// Captures `docker compose logs` for `project` (whose compose file lives in
/// `workdir`) into the evidence dir, echoing to stderr. Best-effort — no
/// branch on the result; a dead docker socket has bigger problems than a lost
/// log file. Standalone so a compose-up failure can dump logs BEFORE the
/// `FullStack` (and its `dump_logs`) exists.
fn dump_compose_logs(project: &str, workdir: &Path) {
    let out = std::process::Command::new("docker")
        .args(["compose", "-p", project, "-f", "docker-compose.yml", "logs"])
        .current_dir(workdir)
        .output();
    match out {
        Ok(o) => {
            eprintln!("--- docker compose logs (project {project}) ---");
            eprintln!("{}", String::from_utf8_lossy(&o.stdout));
            if !o.stdout.is_empty() && !o.stderr.is_empty() {
                eprintln!("--- stderr ---");
                eprintln!("{}", String::from_utf8_lossy(&o.stderr));
            }
            eprintln!("--- end logs ---");
            let dir = resolve_log_dir(project);
            let text = format!(
                "project {project}\n{}\n--- stderr ---\n{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr),
            );
            let _ = write_evidence(&dir, "compose-logs.txt", &text);
        }
        Err(e) => eprintln!("could not capture docker logs: {e}"),
    }
}

/// Passes `result` through, writing the phase evidence collected so far when
/// it is an error. Startup phases that fail BEFORE the `FullStack` exists
/// (wallet prep, client config, funding, compose-up) have no readiness-failure
/// path to flush for them, and a red run whose artifact comes up empty is
/// exactly the blind spot the evidence dir exists to close.
fn early_failure<T>(
    project: &str,
    phases: &[PhaseRecord],
    result: anyhow::Result<T>,
) -> anyhow::Result<T> {
    early_failure_with(&resolve_log_dir(project), phases, result)
}

/// Pure core of [`early_failure`] taking the evidence dir directly.
fn early_failure_with<T>(
    dir: &Path,
    phases: &[PhaseRecord],
    result: anyhow::Result<T>,
) -> anyhow::Result<T> {
    if let Err(err) = &result {
        println!("{}", failure_annotation(phases, &err.to_string()));
        match write_evidence(dir, "phase-timing.txt", &phase_summary(phases)) {
            Ok(()) => eprintln!("e2e: phase evidence written for the failed startup"),
            Err(e) => eprintln!("e2e: could not write phase evidence: {e:#}"),
        }
    }
    result
}

/// Workflow-command annotation for a failed startup: the phase summary and
/// the error. GitHub actions scan stdout/stderr for these and attach them to
/// the job's check run, which the unauthenticated annotations API serves —
/// the one retrievable text channel for CI triage (job logs and artifact
/// downloads are auth-gated even on public repos). Single-line by contract.
fn failure_annotation(phases: &[PhaseRecord], err: &str) -> String {
    let summary = phase_summary(phases);
    let summary = summary.trim_end().replace('\n', ", ");
    // GitHub drops everything after the first newline of a workflow command,
    // so the error text is flattened too (it carries stderr tails).
    let err = err.replace('\n', " | ");
    format!("::error title=podseq-e2e startup failed::phases: {summary} | error: {err}")
}

#[cfg(test)]
mod tests {

    // --- compose bring-up diagnosability (2026-11-29) ---

    #[test]
    fn compose_failure_message_carries_stdout() {
        // compose v2 writes its errors to stdout; a message that drops it
        // reads as empty in the annotations (the exact blind spot).
        let msg = super::compose_failure_message(
            "docker compose up",
            1,
            "dependency failed to start\n",
            "",
        );
        assert!(msg.contains("dependency failed to start"), "{msg}");
        assert!(msg.contains("docker compose up failed (1)"), "{msg}");
    }

    #[test]
    fn compose_failure_message_labels_both_streams() {
        let msg =
            super::compose_failure_message("docker pull img", 125, "out line\n", "err line\n");
        assert!(msg.contains("--- stdout ---\nout line"), "{msg}");
        assert!(msg.contains("--- stderr ---\nerr line"), "{msg}");
    }

    #[test]
    fn compose_failure_message_omits_empty_streams() {
        let msg = super::compose_failure_message("docker pull img", 1, "  \n", "");
        assert!(!msg.contains("stdout"), "{msg}");
        assert!(!msg.contains("stderr"), "{msg}");
    }

    #[test]
    fn pull_plan_lists_every_stack_image() {
        let plan = super::pull_plan();
        assert_eq!(plan.len(), 3, "{plan:?}");
        assert_eq!(plan[0], super::RETH_IMAGE);
        assert_eq!(plan[1], super::walrus::WALRUS_IMAGE);
        assert_eq!(plan[2], super::PROMETHEUS_IMAGE);
    }

    /// Mirrors the exposition shape the node actually serves: HELP/TYPE
    /// comment lines around bare `name value` samples.
    fn deadline_metrics(status: &str, overdue: &str) -> String {
        format!(
            "# HELP podseq_deadline_status Force-inclusion deadline verdict.\n\
             # TYPE podseq_deadline_status gauge\n\
             podseq_deadline_status {status}\n\
             # HELP podseq_deadline_overdue_seconds Oldest pending past deadline.\n\
             # TYPE podseq_deadline_overdue_seconds gauge\n\
             podseq_deadline_overdue_seconds {overdue}\n"
        )
    }

    #[test]
    fn gauge_parser_finds_the_sample_between_comment_lines() {
        let text = deadline_metrics("1", "0");
        assert_eq!(
            super::parse_prom_gauge(&text, "podseq_deadline_status"),
            Some(1)
        );
        assert_eq!(
            super::parse_prom_gauge(&text, "podseq_deadline_overdue_seconds"),
            Some(0)
        );
    }

    #[test]
    fn gauge_parser_returns_the_last_sample() {
        let text = "podseq_deadline_status 1\npodseq_deadline_status 2\n";
        assert_eq!(
            super::parse_prom_gauge(text, "podseq_deadline_status"),
            Some(2)
        );
    }

    #[test]
    fn gauge_parser_matches_names_exactly() {
        // `_total` shares the prefix but is a different metric; a prefix
        // match would read the wrong gauge.
        let text = "podseq_deadline_status_total 9\npodseq_deadline_status 3\n";
        assert_eq!(
            super::parse_prom_gauge(text, "podseq_deadline_status"),
            Some(3)
        );
    }

    #[test]
    fn gauge_parser_reads_fractional_samples() {
        let text = "podseq_deadline_overdue_seconds 42.000000\n";
        assert_eq!(
            super::parse_prom_gauge(text, "podseq_deadline_overdue_seconds"),
            Some(42)
        );
    }

    #[test]
    fn gauge_parser_is_none_for_an_absent_metric() {
        let text = deadline_metrics("1", "0");
        assert_eq!(
            super::parse_prom_gauge(&text, "podseq_settlement_height"),
            None
        );
        assert_eq!(super::parse_prom_gauge("", "podseq_deadline_status"), None);
    }

    #[test]
    fn full_node_config_keeps_mode_top_level() {
        let toml = super::full_node_config_toml(
            "[walrus]\npublisher_url = \"http://walrus:9000\"\n",
            "https://fullnode.testnet.sui.io:443",
            "0xpackage",
            "0xregistry",
            "0xinbox",
            "pubkey-base64",
        );
        let mode = toml.find("mode = \"full\"").expect("mode line present");
        let first_section = toml.find('[').expect("sections present");
        assert!(
            mode < first_section,
            "mode must precede every section header or serde files it under the last table:\n{toml}"
        );
    }

    #[test]
    fn full_node_config_names_every_required_knob() {
        let toml = super::full_node_config_toml(
            "[walrus]\npublisher_url = \"http://walrus:9000\"\n",
            "https://fullnode.testnet.sui.io:443",
            "0xpackage",
            "0xregistry",
            "0xinbox",
            "pubkey-base64",
        );
        for expected in [
            "[reth]",
            "engine_url = \"http://reth-full:8551\"",
            "rpc_url = \"http://reth-full:8545\"",
            "[walrus]",
            "publisher_url = \"http://walrus:9000\"",
            "[sui]",
            "rpc_url = \"https://fullnode.testnet.sui.io:443\"",
            "settlement_package_id = \"0xpackage\"",
            "registry_id = \"0xregistry\"",
            "inbox_id = \"0xinbox\"",
            "sequencer_pubkey = \"pubkey-base64\"",
            "block_time_ms = 2000",
            "no_p2p = true",
            "enabled = true",
            "listen_addr = \"0.0.0.0:9464\"",
        ] {
            assert!(toml.contains(expected), "missing {expected:?} in:\n{toml}");
        }
        assert!(
            !toml.contains("key_path"),
            "a full node carries no signer key:\n{toml}"
        );
    }

    use super::abi;

    /// Builds the ABI encoding of a Solidity `string` with optional 4-byte
    /// selector prefix (for revert payloads) and a 32-byte offset word (for
    /// direct `string` returns).
    fn encode_string(payload: &str, with_selector: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if with_selector {
            out.extend_from_slice(&[0x08, 0xc3, 0x79, 0xa0]); // Error(string) selector
        }
        // offset word = 0x20 (32)
        out.extend_from_slice(&[0u8; 31]);
        out.push(0x20);
        // length word (32 bytes, big-endian, value in low bytes)
        out.extend_from_slice(&[0u8; 24]);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        out.extend_from_slice(payload.as_bytes());
        let pad = (32 - (payload.len() % 32)) % 32;
        out.extend(std::iter::repeat_n(0u8, pad));
        out
    }

    #[test]
    fn word_len_reads_right_aligned_value() {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(abi::word_len(&w), 0x0102030405060708);
        assert_eq!(abi::word_len(&[0u8; 32]), 0);
    }

    #[test]
    fn decode_abi_string_reads_coin_type_return() {
        let bytes = encode_string("0x2::sui::SUI", false);
        assert_eq!(
            abi::decode_abi_string_at(&bytes, 32).unwrap(),
            "0x2::sui::SUI"
        );
    }

    #[test]
    fn decode_abi_string_reads_revert_payload() {
        let bytes = encode_string("bad coin type", true);
        assert_eq!(
            abi::decode_abi_string_at(&bytes, 36).unwrap(),
            "bad coin type"
        );
    }

    #[test]
    fn decode_abi_string_does_not_panic_on_full_length_word() {
        // Regression: a fully-populated 32-byte length word must error, not panic.
        let mut bytes = vec![0u8; 32];
        bytes.extend_from_slice(&[0xff; 32]);
        bytes.extend_from_slice(&[0u8; 32]);
        assert!(abi::decode_abi_string_at(&bytes, 32).is_err());
    }

    #[test]
    fn decode_abi_string_rejects_short_buffer() {
        assert!(abi::decode_abi_string_at(&[0u8; 10], 32).is_err());
        assert!(abi::decode_abi_string_at(&[0u8; 10], 36).is_err());
    }

    #[test]
    fn decode_revert_string_roundtrips_known_payload() {
        let bytes = encode_string("invalid opcode", true);
        let hex = format!("0x{}", hex::encode(&bytes));
        assert_eq!(abi::decode_revert_string(&hex), "invalid opcode");
    }

    #[test]
    fn encode_mint_matches_contract_signature() {
        use alloy_primitives::{Address, U256};
        let calldata = abi::encode_mint(Address::with_last_byte(0x42), 0xab, 0x05);
        assert_eq!(calldata.len(), 4 + 96);
        let mut expected = abi::selector(b"mint(address,uint256,uint64)");
        let mut word = [0u8; 32];
        word[12..].copy_from_slice(Address::with_last_byte(0x42).as_ref());
        expected.extend_from_slice(&word);
        expected.extend_from_slice(&abi::abi_word(U256::from(0xab)));
        expected.extend_from_slice(&abi::abi_word(U256::from(0x05)));
        assert_eq!(calldata, expected);
    }

    // --- startup evidence: phase timings + retrievable log files ---

    #[test]
    fn phase_record_summary_names_and_seconds() {
        assert_eq!(
            super::PhaseRecord {
                name: "walrus-funding",
                elapsed_secs: 212,
            }
            .summary(),
            "walrus-funding: 212s"
        );
    }

    #[test]
    fn phase_summary_renders_one_line_per_record() {
        let records = vec![
            super::PhaseRecord {
                name: "walrus-wallet-prep",
                elapsed_secs: 0,
            },
            super::PhaseRecord {
                name: "walrus-funding",
                elapsed_secs: 212,
            },
            super::PhaseRecord {
                name: "compose-up",
                elapsed_secs: 87,
            },
        ];
        let text = super::phase_summary(&records);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines,
            [
                "walrus-wallet-prep: 0s",
                "walrus-funding: 212s",
                "compose-up: 87s"
            ]
        );
    }

    #[test]
    fn phase_summary_empty_is_empty() {
        assert_eq!(super::phase_summary(&[]), "");
    }

    #[test]
    fn resolve_log_dir_defaults_next_to_the_e2e_crate() {
        let dir = super::resolve_log_dir_with("proj-1", None);
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap();
        assert_eq!(dir, repo_root.join("e2e-logs").join("proj-1"));
    }

    #[test]
    fn resolve_log_dir_env_override_wins_and_namespaces_per_project() {
        let dir =
            super::resolve_log_dir_with("proj-2", Some(std::ffi::OsStr::new("/tmp/artifacts")));
        assert_eq!(dir, std::path::Path::new("/tmp/artifacts").join("proj-2"));
    }

    #[test]
    fn write_evidence_creates_dir_and_file() {
        let root = std::env::temp_dir().join(format!("podseq-e2e-evidence-{}", std::process::id()));
        let dir = root.join("logs").join("proj");
        super::write_evidence(&dir, "phase-timing.txt", "a: 1s\n").unwrap();
        let written = std::fs::read_to_string(dir.join("phase-timing.txt")).unwrap();
        assert_eq!(written, "a: 1s\n");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn da_leg_summary_names_count_and_last_error() {
        let root = std::env::temp_dir().join(format!("podseq-e2e-daleg-{}", std::process::id()));
        let dir = root.join("logs").join("proj");
        super::write_evidence(
            &dir,
            "compose-logs.txt",
            "podseq-1  | INFO block built height=9\n\
             podseq-1  | ERROR DA batch publish failed; retrying in 500ms error=transport\n\
             walrus-1  | INFO writing 1 blob\n\
             podseq-1  | ERROR DA batch publish failed; retrying in 1s blocks=25 error=data availability failure: transport error: error sending request for url (http://walrus:9000/v1/blobs?epochs=1&permanent=true)\n",
        )
        .unwrap();
        let summary = super::da_leg_summary(&dir).expect("summary from a failing log");
        assert!(
            summary.contains("DA publish failing: 2 error(s) logged"),
            "{summary}"
        );
        assert!(summary.contains("last: "), "{summary}");
        assert!(summary.contains("error sending request"), "{summary}");
        assert!(
            !summary.contains('\n'),
            "single line for the annotation channel: {summary}"
        );
        assert!(summary.len() <= 200, "bounded: {summary}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn da_leg_summary_is_none_without_da_failures_or_logs() {
        let root =
            std::env::temp_dir().join(format!("podseq-e2e-daleg-none-{}", std::process::id()));
        let dir = root.join("logs").join("proj");
        // No compose-logs.txt at all.
        assert!(super::da_leg_summary(&dir).is_none());
        // Logs without DA failures.
        super::write_evidence(
            &dir,
            "compose-logs.txt",
            "podseq-1  | INFO block built height=1\n",
        )
        .unwrap();
        assert!(super::da_leg_summary(&dir).is_none());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn early_failure_ok_passes_through_without_writing() {
        let root = std::env::temp_dir().join(format!("podseq-e2e-early-ok-{}", std::process::id()));
        let dir = root.join("logs").join("proj");
        let passed = super::early_failure_with(&dir, &[], Ok(7u8));
        assert_eq!(passed.unwrap(), 7);
        assert!(!dir.exists(), "an Ok result must not write evidence");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn early_failure_err_writes_phase_evidence_and_passes_through() {
        let root =
            std::env::temp_dir().join(format!("podseq-e2e-early-err-{}", std::process::id()));
        let dir = root.join("logs").join("proj");
        let phases = vec![super::PhaseRecord {
            name: "walrus-funding",
            elapsed_secs: 212,
        }];
        let passed = super::early_failure_with::<u8>(&dir, &phases, Err(anyhow::anyhow!("boom")));
        assert_eq!(passed.unwrap_err().to_string(), "boom");
        let written = std::fs::read_to_string(dir.join("phase-timing.txt")).unwrap();
        assert_eq!(written, "walrus-funding: 212s\n");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn failure_annotation_carries_phases_and_error() {
        let phases = vec![
            super::PhaseRecord {
                name: "walrus-wallet-prep",
                elapsed_secs: 1,
            },
            super::PhaseRecord {
                name: "walrus-funding",
                elapsed_secs: 1042,
            },
        ];
        let annotation = super::failure_annotation(&phases, "walrus-fund failed (exit 1)");
        assert!(annotation.starts_with("::error title=podseq-e2e startup failed::"));
        assert!(annotation.contains("walrus-funding: 1042s"));
        assert!(annotation.contains("walrus-fund failed (exit 1)"));
        assert!(
            !annotation.contains('\n'),
            "workflow commands are single-line"
        );
    }

    /// The error text itself can be multiline (refill_failure_message rides
    /// in there with a stderr tail) — GitHub drops everything after the first
    /// newline of a workflow command, so the annotation must flatten it.
    #[test]
    fn failure_annotation_flattens_a_multiline_error() {
        let annotation = super::failure_annotation(
            &[],
            "faucet refill helper failed: exit status: 1\n--- stderr tail ---\nfaucet did not pay after 3 attempts",
        );
        assert!(
            !annotation.contains('\n'),
            "workflow commands are single-line: {annotation}"
        );
        assert!(
            annotation.contains("faucet did not pay after 3 attempts"),
            "the cause survives the flattening: {annotation}"
        );
    }

    // --- carrier drill log decode (2026-12-13 CI failure) ---

    /// What Reth actually returns in `data` for
    /// `Carried(uint256 indexed nonce, bytes data)` with payload deadbeef:
    /// the tuple encoding — offset word 0x20, length word 4, payload
    /// right-padded to a full word.
    const REAL_CARRIED_DATA_4B: &str = concat!(
        "0x0000000000000000000000000000000000000000000000000000000000000020",
        "0000000000000000000000000000000000000000000000000000000000000004",
        "deadbeef00000000000000000000000000000000000000000000000000000000"
    );

    #[test]
    fn carried_log_data_matches_the_real_event_shape() {
        assert!(super::carrier::carried_log_data_matches(
            REAL_CARRIED_DATA_4B,
            &[0xde, 0xad, 0xbe, 0xef]
        ));
    }

    #[test]
    fn carried_log_data_matches_a_full_word_payload() {
        let payload = [0xde_u8; 32];
        let mut raw = vec![0_u8; 31];
        raw.push(32);
        raw.extend_from_slice(&[0_u8; 31]);
        raw.push(32);
        raw.extend_from_slice(&payload);
        let data = format!("0x{}", hex::encode(raw));
        assert!(super::carrier::carried_log_data_matches(&data, &payload));
    }

    #[test]
    fn carried_log_data_matches_an_empty_payload() {
        // offset word 0x20, length word 0 — 64 bytes, no payload word.
        let data = concat!(
            "0x0000000000000000000000000000000000000000000000000000000000000020",
            "0000000000000000000000000000000000000000000000000000000000000000"
        );
        assert!(super::carrier::carried_log_data_matches(data, &[]));
    }

    #[test]
    fn carried_log_data_rejects_a_wrong_payload() {
        assert!(!super::carrier::carried_log_data_matches(
            REAL_CARRIED_DATA_4B,
            &[0xde, 0xad, 0xbe, 0xef, 0x00]
        ));
        assert!(!super::carrier::carried_log_data_matches(
            REAL_CARRIED_DATA_4B,
            &[0xde, 0xad, 0xbe, 0xee]
        ));
    }

    #[test]
    fn carried_log_data_rejects_a_length_mismatch() {
        // Same shape, length word claims 5: the padded payload slice has no
        // fifth byte.
        let data = concat!(
            "0x0000000000000000000000000000000000000000000000000000000000000020",
            "0000000000000000000000000000000000000000000000000000000000000005",
            "deadbeef00000000000000000000000000000000000000000000000000000000"
        );
        assert!(!super::carrier::carried_log_data_matches(
            data,
            &[0xde, 0xad, 0xbe, 0xef]
        ));
    }

    #[test]
    fn carried_log_data_rejects_the_bare_bytes_encoding() {
        // The shape the pre-fix decoder assumed — [length][payload] with no
        // offset word — is not what an event data tuple encodes; it must not
        // match (regression pin for the 2026-12-13 drill failure).
        let data = concat!(
            "0x0000000000000000000000000000000000000000000000000000000000000004",
            "deadbeef00000000000000000000000000000000000000000000000000000000"
        );
        assert!(!super::carrier::carried_log_data_matches(
            data,
            &[0xde, 0xad, 0xbe, 0xef]
        ));
    }

    #[test]
    fn carried_log_data_rejects_a_foreign_offset_word() {
        // Offset pointing past the payload section: not this event's encoding.
        let data = concat!(
            "0x0000000000000000000000000000000000000000000000000000000000000040",
            "0000000000000000000000000000000000000000000000000000000000000004",
            "deadbeef00000000000000000000000000000000000000000000000000000000"
        );
        assert!(!super::carrier::carried_log_data_matches(
            data,
            &[0xde, 0xad, 0xbe, 0xef]
        ));
    }

    #[test]
    fn carried_log_data_rejects_short_and_non_hex_input() {
        assert!(!super::carrier::carried_log_data_matches(
            "0xdeadbeef",
            &[0xde]
        ));
        assert!(!super::carrier::carried_log_data_matches("", &[]));
        assert!(!super::carrier::carried_log_data_matches("zz", &[]));
    }

    #[test]
    fn carried_event_topic_is_pinned() {
        assert_eq!(
            super::carrier::CARRIED_EVENT_TOPIC,
            alloy_primitives::keccak256("Carried(uint256,bytes)".as_bytes()).to_string()
        );
    }

    fn carried_entry(topic: Option<&str>, data: &str) -> serde_json::Value {
        let mut entry = serde_json::json!({ "data": data });
        if let Some(t) = topic {
            entry["topics"] = serde_json::json!([t, "0x02"]);
        }
        entry
    }

    #[test]
    fn carried_log_entry_matches_a_real_entry() {
        let entry = carried_entry(
            Some(super::carrier::CARRIED_EVENT_TOPIC),
            REAL_CARRIED_DATA_4B,
        );
        assert_eq!(
            super::carrier::carried_log_entry_matches(&entry, &[0xde, 0xad, 0xbe, 0xef]),
            (true, true)
        );
    }

    #[test]
    fn carried_log_entry_reports_a_carried_topic_with_wrong_data() {
        let entry = carried_entry(
            Some(super::carrier::CARRIED_EVENT_TOPIC),
            "0xdeadbeef00000000000000000000000000000000000000000000000000000000",
        );
        assert_eq!(
            super::carrier::carried_log_entry_matches(&entry, &[0xde, 0xad, 0xbe, 0xef]),
            (false, true)
        );
    }

    #[test]
    fn carried_log_entry_skips_foreign_topics_and_shapeless_entries() {
        let other_topic = carried_entry(
            Some("0x0000000000000000000000000000000000000000000000000000000000000001"),
            REAL_CARRIED_DATA_4B,
        );
        assert_eq!(
            super::carrier::carried_log_entry_matches(&other_topic, &[0xde, 0xad, 0xbe, 0xef]),
            (false, false)
        );
        let no_topics = carried_entry(None, REAL_CARRIED_DATA_4B);
        assert_eq!(
            super::carrier::carried_log_entry_matches(&no_topics, &[0xde, 0xad, 0xbe, 0xef]),
            (false, false)
        );
        let no_data = serde_json::json!({ "topics": [super::carrier::CARRIED_EVENT_TOPIC] });
        assert_eq!(
            super::carrier::carried_log_entry_matches(&no_data, &[0xde, 0xad, 0xbe, 0xef]),
            (false, true)
        );
    }

    // ---------- compose ps state parsing ----------

    /// Docker-docs JSONL shape (compose >= 2.21): one object per line with
    /// the machine `State` field and NO `Status` field at all. The 12-31 CI
    /// run: the relayer-kill drill's exited poll read the absent `Status`
    /// field forever while the container sat exited (exit 70) — the drill
    /// bailed "did not crash" on a crashed process.
    #[test]
    fn compose_ps_state_reads_the_machine_state_field() {
        let exited = r#"{"ID":"abc","Name":"p-podseq-1","Command":"/app/podseq","Project":"p","Service":"podseq","State":"exited","Health":"","ExitCode":70,"Publishers":null}"#;
        let running = r#"{"ID":"def","Name":"p-podseq-1","Command":"/app/podseq","Project":"p","Service":"podseq","State":"running","Health":"","ExitCode":0,"Publishers":null}"#;
        assert_eq!(
            super::compose_ps_container_state(exited).as_deref(),
            Some("exited")
        );
        assert_eq!(
            super::compose_ps_container_state(running).as_deref(),
            Some("running")
        );
        // First line wins.
        let both = format!("{exited}\n{running}");
        assert_eq!(
            super::compose_ps_container_state(&both).as_deref(),
            Some("exited")
        );
    }

    /// compose < 2.21 emitted the whole report as one array on a single
    /// line; some versions carry a human `Status` ("Exited (70) ...")
    /// worth falling back to when `State` is absent.
    #[test]
    fn compose_ps_state_reads_legacy_array_and_status_forms() {
        let array = r#"[{"State":"exited","ExitCode":70},{"State":"running","ExitCode":0}]"#;
        assert_eq!(
            super::compose_ps_container_state(array).as_deref(),
            Some("exited")
        );
        let human = r#"{"Status":"Exited (70) 2 minutes ago"}"#;
        assert_eq!(
            super::compose_ps_container_state(human).as_deref(),
            Some("Exited (70) 2 minutes ago")
        );
    }

    /// Unparseable or field-less output reads as `None` — the caller keeps
    /// polling instead of misreading a state it cannot see.
    #[test]
    fn compose_ps_state_returns_none_without_a_state_field() {
        assert_eq!(super::compose_ps_container_state(""), None);
        assert_eq!(super::compose_ps_container_state("docker: not found"), None);
        assert_eq!(
            super::compose_ps_container_state(r#"{"Name":"p-podseq-1"}"#),
            None
        );
    }

    /// The exited verdict matches the machine state and the capitalized
    /// human form alike, and only exited — not restarting/running/created.
    #[test]
    fn state_is_exited_matches_machine_and_human_forms_only() {
        assert!(super::state_is_exited("exited"));
        assert!(super::state_is_exited("Exited (70) 2 minutes ago"));
        assert!(!super::state_is_exited("running"));
        assert!(!super::state_is_exited("restarting"));
        assert!(!super::state_is_exited("created"));
    }
}
