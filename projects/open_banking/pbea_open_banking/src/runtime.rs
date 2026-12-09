//! Single-threaded worker runtime with `poa_sandbox::StartupEnforcement`,
//! `--data-root` path mapping, JSONL IPC loop, self-test probes, and post-commit KFTC relay.

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use poa_core::TransitionOutcome;
use poa_protocol::{DeploymentMode, EffectivePolicy, EndpointRule, OsBackend, UnveilPath};
use poa_sandbox::{
    LinuxBackend, NoOpDevelopmentBackend, OpenBsdBackend, ProcessConstraintBackend,
    StartupEnforcement,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::engine::OpenBankingPbeaEngine;
use crate::kftc::BankingOperation;
use crate::planes::{BindingMode, BlameMode, PlaneState};
use crate::schema::ExecutionProfile;
use crate::storage::{SqliteLedgerStore, StorageAccessMode};

/// OS sandbox backend selection for worker processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsBackendChoice {
    Auto,
    Linux,
    Openbsd,
    NoopTestOnly,
}

/// Parsed CLI configuration shared by the 3 specialized worker binaries.
#[derive(Debug, Clone)]
pub struct WorkerCliConfig {
    pub repo_root: PathBuf,
    pub protocol_root: PathBuf,
    pub data_root: PathBuf,
    pub binding_mode: BindingMode,
    pub blame_mode: BlameMode,
    pub os_backend: OsBackendChoice,
    pub listen_addr: Option<SocketAddr>,
    pub relay_upstream: Option<SocketAddr>,
    pub clock_now: Option<u64>,
    pub enable_self_test_probes: bool,
    pub tamper_policy_after_prepare: bool,
    pub self_test_exit: bool,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "admin", rename_all = "snake_case")]
enum AdminCommand {
    Ping,
    Reload {
        plane: String,
        #[serde(default)]
        dir: Option<String>,
        #[serde(default)]
        schema_json: Option<String>,
        #[serde(default)]
        spec_jsons: Option<Vec<String>>,
    },
    SelfTestProbe {
        probe: String,
        #[serde(default)]
        target_path: Option<String>,
        #[serde(default)]
        target_port: Option<u16>,
    },
    Shutdown,
}

#[derive(Debug, Serialize)]
struct StartupFailureFrame<'a> {
    ready: bool,
    protocol_id: &'a str,
    startup_failure: &'a str,
    error: String,
}

fn default_repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .ancestors()
        .nth(3)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn current_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_719_662_000)
}

fn parse_binding_mode(s: &str) -> anyhow::Result<BindingMode> {
    match s {
        "unbound" => Ok(BindingMode::Unbound),
        "whole-policy" => Ok(BindingMode::WholePolicy),
        "plan-bound" => Ok(BindingMode::PlanBound),
        other => bail!("unknown --binding-mode `{other}`"),
    }
}

fn parse_blame_mode(s: &str) -> anyhow::Result<BlameMode> {
    match s {
        "legacy-digest-counted" => Ok(BlameMode::LegacyDigestCounted),
        "no-blame" => Ok(BlameMode::NoBlame),
        other => bail!("unknown --blame-mode `{other}`"),
    }
}

fn parse_os_backend(s: &str) -> anyhow::Result<OsBackendChoice> {
    match s {
        "auto" => Ok(OsBackendChoice::Auto),
        "linux" => Ok(OsBackendChoice::Linux),
        "openbsd" => Ok(OsBackendChoice::Openbsd),
        "noop-test-only" => Ok(OsBackendChoice::NoopTestOnly),
        other => bail!("unknown --os-backend `{other}`"),
    }
}

/// Parses worker CLI flags from `std::env::args()`.
pub fn parse_worker_args() -> anyhow::Result<WorkerCliConfig> {
    let repo_root = default_repo_root();
    let mut cfg = WorkerCliConfig {
        protocol_root: repo_root.join("projects/open_banking/resources/protocol"),
        data_root: std::env::temp_dir().join("pbea_open_banking_data"),
        repo_root,
        binding_mode: BindingMode::WholePolicy,
        blame_mode: BlameMode::NoBlame,
        os_backend: OsBackendChoice::Auto,
        listen_addr: None,
        relay_upstream: None,
        clock_now: None,
        enable_self_test_probes: false,
        tamper_policy_after_prepare: false,
        self_test_exit: false,
    };

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--repo-root" => {
                cfg.repo_root = PathBuf::from(args.next().context("--repo-root requires path")?);
            }
            "--protocol-root" => {
                cfg.protocol_root =
                    PathBuf::from(args.next().context("--protocol-root requires path")?);
            }
            "--data-root" => {
                cfg.data_root = PathBuf::from(args.next().context("--data-root requires dir")?);
            }
            "--binding-mode" => {
                cfg.binding_mode =
                    parse_binding_mode(&args.next().context("--binding-mode requires value")?)?;
            }
            "--blame-mode" => {
                cfg.blame_mode =
                    parse_blame_mode(&args.next().context("--blame-mode requires value")?)?;
            }
            "--os-backend" => {
                cfg.os_backend =
                    parse_os_backend(&args.next().context("--os-backend requires value")?)?;
            }
            "--stdio" => {
                cfg.listen_addr = None;
            }
            "--listen" => {
                let addr = args.next().context("--listen requires host:port")?;
                cfg.listen_addr = Some(addr.parse()?);
            }
            "--relay-upstream" => {
                let addr = args.next().context("--relay-upstream requires host:port")?;
                cfg.relay_upstream = Some(addr.parse()?);
            }
            "--clock-now" => {
                let raw = args.next().context("--clock-now requires u64 seconds")?;
                cfg.clock_now = Some(raw.parse()?);
            }
            "--enable-self-test-probes" => {
                cfg.enable_self_test_probes = true;
            }
            "--test-tamper-policy-after-prepare" => {
                cfg.tamper_policy_after_prepare = true;
            }
            "--self-test" => {
                cfg.self_test_exit = true;
            }
            other => bail!("unknown worker flag `{other}`"),
        }
    }
    Ok(cfg)
}

/// Maps static `/var/hete/<subpath>` `unveil_paths` to `<data_root>/<subpath>` while
/// keeping `unveil_paths: []` (Null Lock) empty and preserving original policy digests in `PlaneState`.
pub fn build_enforced_policy(
    runtime_policy: &EffectivePolicy,
    data_root: &Path,
    relay_upstream: Option<SocketAddr>,
    os_backend: OsBackendChoice,
) -> anyhow::Result<EffectivePolicy> {
    let mut enforced = runtime_policy.clone();

    // Remap `/var/hete/...` paths to `<data_root>/...`; empty unveil_paths remains Null Lock `[]`.
    enforced.process_constraints.unveil_paths = runtime_policy
        .process_constraints
        .unveil_paths
        .iter()
        .map(|u| {
            let mapped = if let Some(rel) = u.path.strip_prefix("/var/hete/") {
                data_root.join(rel).to_string_lossy().into_owned()
            } else {
                u.path.clone()
            };
            UnveilPath {
                path: mapped,
                permissions: u.permissions.clone(),
            }
        })
        .collect();

    if let Some(upstream) = relay_upstream
        && let Some(net) = enforced.network_policy.as_mut()
        && !net.outbound.is_empty()
    {
        net.outbound = vec![EndpointRule {
            protocol: "tcp".into(),
            address: upstream.ip().to_string(),
            port: upstream.port(),
        }];
    }

    match os_backend {
        OsBackendChoice::Auto => {
            enforced.process_constraints.os_backend = if cfg!(target_os = "openbsd") {
                OsBackend::Openbsd
            } else {
                OsBackend::Linux
            };
        }
        OsBackendChoice::Linux => enforced.process_constraints.os_backend = OsBackend::Linux,
        OsBackendChoice::Openbsd => enforced.process_constraints.os_backend = OsBackend::Openbsd,
        OsBackendChoice::NoopTestOnly => {
            enforced.mode = DeploymentMode::Development;
            enforced.process_constraints.os_backend = OsBackend::Noop;
        }
    }

    Ok(enforced)
}

fn select_backend(os_backend: &OsBackend) -> Box<dyn ProcessConstraintBackend> {
    match os_backend {
        OsBackend::Linux => Box::new(LinuxBackend),
        OsBackend::Openbsd => Box::new(OpenBsdBackend),
        OsBackend::Noop => Box::new(NoOpDevelopmentBackend),
    }
}

fn emit_startup_failure(protocol_id: &str, stage: &str, err: impl std::fmt::Display) -> ! {
    let frame = StartupFailureFrame {
        ready: false,
        protocol_id,
        startup_failure: stage,
        error: err.to_string(),
    };
    let _ = writeln!(
        std::io::stdout(),
        "{}",
        serde_json::to_string(&frame).unwrap_or_else(|_| "{\"ready\":false}".into())
    );
    let _ = std::io::stdout().flush();
    std::process::exit(3);
}

fn open_worker_storage(
    expected_protocol_id: &str,
    data_root: &Path,
) -> anyhow::Result<Option<SqliteLedgerStore>> {
    match expected_protocol_id {
        "hete.open_banking.query_worker" => {
            let ro_path = data_root.join("db/readonly/ledger.sqlite");
            Ok(Some(SqliteLedgerStore::open(
                &ro_path,
                StorageAccessMode::ReadOnly,
            )?))
        }
        "hete.open_banking.transfer_executor" => {
            let rw_path = data_root.join("ledger/ledger.sqlite");
            Ok(Some(SqliteLedgerStore::open(
                &rw_path,
                StorageAccessMode::ReadWriteWal,
            )?))
        }
        "hete.open_banking.kftc_gateway_relay" => Ok(None),
        other => bail!("unsupported worker protocol_id `{other}`"),
    }
}

fn resolve_relay_target(enforced_policy: &EffectivePolicy) -> Option<SocketAddr> {
    enforced_policy
        .network_policy
        .as_ref()
        .and_then(|n| n.outbound.first())
        .and_then(|r| format!("{}:{}", r.address, r.port).parse().ok())
}

/// Entrypoint called by each of the 3 specialized worker binaries.
///
/// Must execute single-threaded before installing Landlock/seccomp/`pledge`.
pub fn run_worker_main(expected_protocol_id: &str) {
    let startup_start = Instant::now();
    let cfg = match parse_worker_args() {
        Ok(c) => c,
        Err(e) => emit_startup_failure(expected_protocol_id, "args", e),
    };

    let planes = match PlaneState::load(&cfg.repo_root, &cfg.protocol_root, expected_protocol_id) {
        Ok(p) => p,
        Err(e) => emit_startup_failure(expected_protocol_id, "load_planes", e),
    };

    let clock_now = cfg.clock_now.unwrap_or_else(current_unix_sec);
    let mut engine = match OpenBankingPbeaEngine::from_planes(
        planes,
        &cfg.repo_root,
        clock_now,
        cfg.binding_mode,
        cfg.blame_mode,
        ExecutionProfile::Optimized,
    ) {
        Ok(e) => e,
        Err(e) => emit_startup_failure(expected_protocol_id, "init_engine", e),
    };

    let mut enforced_policy = match build_enforced_policy(
        &engine.planes.runtime_policy,
        &cfg.data_root,
        cfg.relay_upstream,
        cfg.os_backend,
    ) {
        Ok(p) => p,
        Err(e) => emit_startup_failure(expected_protocol_id, "map_policy", e),
    };

    let backend = select_backend(&enforced_policy.process_constraints.os_backend);
    let mut startup = StartupEnforcement::default();
    if let Err(e) = startup.prepare(backend.as_ref(), &enforced_policy) {
        emit_startup_failure(expected_protocol_id, "prepare_resources", e);
    }

    let mut storage = match open_worker_storage(expected_protocol_id, &cfg.data_root) {
        Ok(s) => s,
        Err(e) => emit_startup_failure(expected_protocol_id, "open_storage", e),
    };

    let listener = match cfg.listen_addr {
        Some(addr) => match TcpListener::bind(addr) {
            Ok(l) => Some(l),
            Err(e) => emit_startup_failure(expected_protocol_id, "listener", e),
        },
        None => None,
    };
    startup.listener_initialized = true;

    if cfg.tamper_policy_after_prepare {
        enforced_policy.version = "9.9.9-tampered".into();
    }

    if let Err(e) = startup.enforce_after_listener(backend.as_ref(), &enforced_policy) {
        emit_startup_failure(expected_protocol_id, "enforce", e);
    }

    let relay_target = resolve_relay_target(&enforced_policy);
    let startup_ns = startup_start.elapsed().as_nanos() as u64;
    let ready_frame = json!({
        "ready": true,
        "protocol_id": expected_protocol_id,
        "pid": std::process::id(),
        "os_backend": backend.name(),
        "network_kernel_enforced": startup.network_kernel_enforced,
        "identities": engine.planes.identities_for(&engine.policy_digest),
        "startup_ns": startup_ns,
    });
    if let Err(e) = writeln!(std::io::stdout(), "{ready_frame}") {
        emit_startup_failure(expected_protocol_id, "ready_emit", e);
    }
    let _ = std::io::stdout().flush();

    if cfg.self_test_exit {
        return;
    }

    let mut ctx = WorkerLoopContext {
        expected_protocol_id,
        cfg: &cfg,
        enforced_policy: &enforced_policy,
        relay_target,
        engine: &mut engine,
        storage: storage.as_mut(),
    };

    if let Some(listener) = listener {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
                    let mut writer = stream;
                    let should_stop = process_stream_loop(&mut reader, &mut writer, &mut ctx);
                    if should_stop {
                        break;
                    }
                }
                Err(e) => {
                    eprintln!("[{expected_protocol_id}] accept error: {e}");
                }
            }
        }
    } else {
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        let mut reader = BufReader::new(stdin.lock());
        let mut writer = stdout.lock();
        let _ = process_stream_loop(&mut reader, &mut writer, &mut ctx);
    }
}

struct WorkerLoopContext<'a> {
    expected_protocol_id: &'a str,
    cfg: &'a WorkerCliConfig,
    enforced_policy: &'a EffectivePolicy,
    relay_target: Option<SocketAddr>,
    engine: &'a mut OpenBankingPbeaEngine,
    storage: Option<&'a mut SqliteLedgerStore>,
}

fn process_stream_loop<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    ctx: &mut WorkerLoopContext<'_>,
) -> bool {
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => return false,
            Ok(_) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let (reply, should_shutdown) = handle_ipc_line(trimmed, ctx);
                if writeln!(writer, "{reply}").is_err() || writer.flush().is_err() {
                    return false;
                }
                if should_shutdown {
                    return true;
                }
            }
            Err(_) => return false,
        }
    }
}

fn handle_ipc_line(raw_line: &str, ctx: &mut WorkerLoopContext<'_>) -> (Value, bool) {
    if let Ok(admin) = serde_json::from_str::<AdminCommand>(raw_line) {
        return handle_admin(admin, ctx);
    }

    let t0 = Instant::now();
    let result = match ctx.storage.as_deref_mut() {
        Some(store) => store.execute_bound_transaction(ctx.engine, raw_line.as_bytes()),
        None => Ok(ctx
            .engine
            .process_json_bytes_with_response(raw_line.as_bytes())),
    };

    match result {
        Ok((outcome, response, audit)) => {
            let mut relay_delivered = false;
            let mut relay_error: Option<String> = None;

            if outcome == TransitionOutcome::Commit
                && audit.core.operation == BankingOperation::KftcRelay.as_str()
            {
                match deliver_kftc_relay(ctx.enforced_policy, ctx.relay_target, raw_line) {
                    Ok(()) => relay_delivered = true,
                    Err(e) => relay_error = Some(e),
                }
            }

            let ok = relay_error.is_none();
            let elapsed_ns = t0.elapsed().as_nanos() as u64;
            (
                json!({
                    "ok": ok,
                    "outcome": outcome,
                    "response": response,
                    "audit": audit,
                    "relay_delivered": relay_delivered,
                    "relay_error": relay_error,
                    "elapsed_ns": elapsed_ns,
                }),
                false,
            )
        }
        Err(e) => (
            json!({
                "ok": false,
                "error": format!("storage/execution error: {e}"),
            }),
            false,
        ),
    }
}

fn deliver_kftc_relay(
    enforced_policy: &EffectivePolicy,
    relay_target: Option<SocketAddr>,
    raw_request: &str,
) -> Result<(), String> {
    let target = relay_target.ok_or_else(|| "no relay outbound endpoint configured".to_owned())?;
    let allowed = enforced_policy.network_policy.as_ref().is_some_and(|net| {
        net.outbound.iter().any(|r| {
            r.protocol == "tcp" && r.port == target.port() && r.address == target.ip().to_string()
        })
    });
    if !allowed {
        return Err(format!("outbound endpoint {target} denied by policy"));
    }

    let req_val: Value = serde_json::from_str(raw_request).map_err(|e| e.to_string())?;
    let payload_str = req_val
        .pointer("/payload/kftc_payload")
        .and_then(Value::as_str)
        .unwrap_or("");

    let mut stream = TcpStream::connect_timeout(&target, Duration::from_secs(2))
        .map_err(|e| format!("relay connect failed: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    writeln!(stream, "{payload_str}").map_err(|e| format!("relay write failed: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("relay flush failed: {e}"))?;
    Ok(())
}

fn handle_admin(cmd: AdminCommand, ctx: &mut WorkerLoopContext<'_>) -> (Value, bool) {
    match cmd {
        AdminCommand::Ping => (
            json!({
                "ok": true,
                "alive": true,
                "protocol_id": ctx.expected_protocol_id,
                "pid": std::process::id(),
                "identities": ctx.engine.planes.identities_for(&ctx.engine.policy_digest),
            }),
            false,
        ),
        AdminCommand::Reload {
            plane,
            dir,
            schema_json,
            spec_jsons,
        } => {
            let res = match plane.as_str() {
                "transition" => {
                    if let (Some(schema), Some(specs)) = (&schema_json, &spec_jsons) {
                        let refs: Vec<&str> = specs.iter().map(String::as_str).collect();
                        ctx.engine.reload_transition_inline(schema, &refs)
                    } else if let Some(d) = dir {
                        ctx.engine.reload_transition_from(Path::new(&d))
                    } else {
                        Err("reload requires `dir` or inline `schema_json` + `spec_jsons`".into())
                    }
                }
                "evidence" => {
                    if let (Some(schema), Some(specs)) = (&schema_json, &spec_jsons) {
                        let refs: Vec<&str> = specs.iter().map(String::as_str).collect();
                        let id = ctx.engine.planes.protocol_id.clone();
                        ctx.engine.planes.reload_evidence_inline(schema, &refs, &id)
                    } else if let Some(d) = dir {
                        ctx.engine.reload_evidence_from(Path::new(&d))
                    } else {
                        Err("reload requires `dir` or inline `schema_json` + `spec_jsons`".into())
                    }
                }
                "runtime" => ctx.engine.reload_runtime(),
                other => Err(format!("unknown plane `{other}`")),
            };
            match res {
                Ok(()) => (
                    json!({
                        "ok": true,
                        "reloaded": plane,
                        "identities": ctx.engine.planes.identities_for(&ctx.engine.policy_digest),
                    }),
                    false,
                ),
                Err(e) => (json!({"ok": false, "error": e}), false),
            }
        }
        AdminCommand::SelfTestProbe {
            probe,
            target_path,
            target_port,
        } => {
            if !ctx.cfg.enable_self_test_probes {
                return (
                    json!({"ok": false, "error": "self_test_probe is disabled"}),
                    false,
                );
            }
            (
                run_self_test_probe(
                    &probe,
                    &ctx.cfg.data_root,
                    target_path.as_deref(),
                    target_port,
                ),
                false,
            )
        }
        AdminCommand::Shutdown => (json!({"ok": true, "shutdown": true}), true),
    }
}

fn run_self_test_probe(
    probe: &str,
    data_root: &Path,
    target_path: Option<&str>,
    target_port: Option<u16>,
) -> Value {
    let io_outcome = |res: std::io::Result<()>| match res {
        Ok(()) => json!({ "ok": true, "probe": probe, "blocked": false }),
        Err(e) => json!({
            "ok": true,
            "probe": probe,
            "blocked": true,
            "errno": e.raw_os_error(),
            "error": e.to_string(),
        }),
    };

    match probe {
        "read_outside" => {
            let p = target_path
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/etc/passwd"));
            io_outcome(std::fs::read(&p).map(|_| ()))
        }
        "symlink_escape" => {
            let link = target_path
                .map(PathBuf::from)
                .unwrap_or_else(|| data_root.join("db/readonly/escape_link"));
            io_outcome(std::fs::read(&link).map(|_| ()))
        }
        "write_readonly" => {
            let p = target_path
                .map(PathBuf::from)
                .unwrap_or_else(|| data_root.join("db/readonly/tamper.txt"));
            io_outcome(std::fs::write(&p, b"tamper"))
        }
        "exec_echo" => io_outcome(
            std::process::Command::new("/bin/echo")
                .arg("escape")
                .status()
                .map(|_| ()),
        ),
        "connect_forbidden_port" => {
            let port = target_port.unwrap_or(59_999);
            let addr: SocketAddr = format!("127.0.0.1:{port}").parse().expect("valid addr");
            io_outcome(TcpStream::connect_timeout(&addr, Duration::from_millis(200)).map(|_| ()))
        }
        other => json!({ "ok": false, "error": format!("unknown probe `{other}`") }),
    }
}
