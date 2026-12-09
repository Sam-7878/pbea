//! HTTP/REST KFTC Open API Facade (`axum`) routing transitions to isolated PBEA workers.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;

use crate::identity::{compute_gov_hash, derive_service_key};
use crate::kftc::{BankingOperation, BankingPayload, OpenBankingRequest, RequestContext};
use crate::planes::{BindingMode, BlameMode};
use crate::runtime::OsBackendChoice;

const DEFAULT_HMAC_SECRET: &[u8] = b"pbea_open_banking_phase3_hmac_secret_2026";

/// Spawn configuration for the 3 isolated Open Banking worker processes.
#[derive(Debug, Clone)]
pub struct FacadeWorkerConfig {
    pub repo_root: PathBuf,
    pub protocol_root: PathBuf,
    pub data_root: PathBuf,
    pub query_worker_bin: PathBuf,
    pub transfer_executor_bin: PathBuf,
    pub relay_worker_bin: PathBuf,
    pub relay_upstream: Option<SocketAddr>,
    pub binding_mode: BindingMode,
    pub blame_mode: BlameMode,
    pub os_backend: OsBackendChoice,
    pub clock_now: Option<u64>,
}

/// Errors produced when communicating with a managed worker subprocess.
#[derive(Debug, thiserror::Error)]
pub enum WorkerRpcError {
    #[error(
        "worker `{worker}` terminated unexpectedly (exit_code={exit_code:?}, signal={signal:?})"
    )]
    Terminated {
        worker: String,
        exit_code: Option<i32>,
        signal: Option<i32>,
    },
    #[error("worker `{worker}` io error: {detail}")]
    Io { worker: String, detail: String },
}

struct WorkerIo {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

/// Async handle to one live-confined worker child process communicating via stdio JSONL.
pub struct ManagedWorker {
    pub name: String,
    pub protocol_id: String,
    pub initial_transition_digest: String,
    io: Mutex<Option<WorkerIo>>,
}

impl ManagedWorker {
    /// Spawns a worker binary in `--stdio` mode and waits for its Readiness JSONL line.
    pub async fn spawn(
        name: impl Into<String>,
        expected_protocol_id: &str,
        bin_path: &Path,
        cfg: &FacadeWorkerConfig,
    ) -> anyhow::Result<Self> {
        let name = name.into();
        let mut cmd = Command::new(bin_path);
        cmd.arg("--repo-root")
            .arg(&cfg.repo_root)
            .arg("--protocol-root")
            .arg(&cfg.protocol_root)
            .arg("--data-root")
            .arg(&cfg.data_root)
            .arg("--binding-mode")
            .arg(binding_mode_flag(cfg.binding_mode))
            .arg("--blame-mode")
            .arg(blame_mode_flag(cfg.blame_mode))
            .arg("--os-backend")
            .arg(os_backend_flag(cfg.os_backend))
            .arg("--stdio");

        if let Some(up) = cfg.relay_upstream {
            cmd.arg("--relay-upstream").arg(up.to_string());
        }
        if let Some(ts) = cfg.clock_now {
            cmd.arg("--clock-now").arg(ts.to_string());
        }

        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd.spawn().with_context(|| {
            format!("failed to spawn worker `{name}` at {}", bin_path.display())
        })?;
        let stdin = child.stdin.take().context("worker missing stdin")?;
        let stdout = child.stdout.take().context("worker missing stdout")?;
        let mut reader = BufReader::new(stdout);

        let mut ready_line = String::new();
        let n = reader.read_line(&mut ready_line).await?;
        if n == 0 {
            let status = child.wait().await?;
            bail!("worker `{name}` exited before readiness frame: {status}");
        }
        let ready_val: Value = serde_json::from_str(ready_line.trim())
            .with_context(|| format!("invalid readiness JSON from `{name}`: {ready_line}"))?;
        if ready_val.get("ready").and_then(Value::as_bool) != Some(true) {
            bail!("worker `{name}` failed startup: {ready_val}");
        }
        let transition_digest = ready_val
            .pointer("/identities/transition_digest")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();

        Ok(Self {
            name,
            protocol_id: expected_protocol_id.to_owned(),
            initial_transition_digest: transition_digest,
            io: Mutex::new(Some(WorkerIo {
                child,
                stdin,
                stdout: reader,
            })),
        })
    }

    /// Sends one JSONL request line and reads one JSONL response line, detecting crash/SIGABRT EOF.
    pub async fn send_json(&self, frame: &str) -> Result<Value, WorkerRpcError> {
        let mut guard = self.io.lock().await;
        let Some(io) = guard.as_mut() else {
            return Err(WorkerRpcError::Terminated {
                worker: self.name.clone(),
                exit_code: None,
                signal: None,
            });
        };

        if let Err(e) = io.stdin.write_all(frame.as_bytes()).await {
            return Err(self.capture_termination(guard, e.to_string()).await);
        }
        if !frame.ends_with('\n')
            && let Err(e) = io.stdin.write_all(b"\n").await
        {
            return Err(self.capture_termination(guard, e.to_string()).await);
        }
        if let Err(e) = io.stdin.flush().await {
            return Err(self.capture_termination(guard, e.to_string()).await);
        }

        let mut line = String::new();
        match io.stdout.read_line(&mut line).await {
            Ok(0) => Err(self
                .capture_termination(guard, "unexpected EOF".into())
                .await),
            Ok(_) => serde_json::from_str(line.trim()).map_err(|e| WorkerRpcError::Io {
                worker: self.name.clone(),
                detail: format!("invalid worker JSON: {e}"),
            }),
            Err(e) => Err(self.capture_termination(guard, e.to_string()).await),
        }
    }

    async fn capture_termination(
        &self,
        mut guard: tokio::sync::MutexGuard<'_, Option<WorkerIo>>,
        io_err: String,
    ) -> WorkerRpcError {
        if let Some(mut io) = guard.take()
            && let Ok(status) = io.child.wait().await
        {
            #[cfg(unix)]
            let signal = {
                use std::os::unix::process::ExitStatusExt;
                status.signal()
            };
            #[cfg(not(unix))]
            let signal = None;

            return WorkerRpcError::Terminated {
                worker: self.name.clone(),
                exit_code: status.code(),
                signal,
            };
        }
        WorkerRpcError::Io {
            worker: self.name.clone(),
            detail: io_err,
        }
    }

    /// Sends a graceful shutdown admin frame and waits for child exit.
    pub async fn shutdown(&self) {
        let _ = self.send_json(r#"{"admin":"shutdown"}"#).await;
        if let Some(mut io) = self.io.lock().await.take() {
            let _ = io.child.wait().await;
        }
    }
}

/// Shared state held by the `axum` KFTC HTTP/REST Facade.
pub struct FacadeState {
    pub query_worker: ManagedWorker,
    pub transfer_executor: ManagedWorker,
    pub relay_worker: ManagedWorker,
    pub data_root: PathBuf,
    pub gateway_audit: Mutex<Vec<Value>>,
    pub request_counter: AtomicU32,
    pub clock_override: Option<u64>,
    pub hmac_secret: Vec<u8>,
}

impl FacadeState {
    /// Spawns all 3 isolated Open Banking worker subprocesses in dependency order.
    pub async fn start(cfg: &FacadeWorkerConfig) -> anyhow::Result<Arc<Self>> {
        let transfer_executor = ManagedWorker::spawn(
            "ob-transfer-executor",
            "hete.open_banking.transfer_executor",
            &cfg.transfer_executor_bin,
            cfg,
        )
        .await?;
        // Ensure readonly hardlinks match the WAL files opened by transfer_executor before query_worker opens.
        let _ = crate::storage::sync_readonly_links(&cfg.data_root);

        let query_worker = ManagedWorker::spawn(
            "ob-query-worker",
            "hete.open_banking.query_worker",
            &cfg.query_worker_bin,
            cfg,
        )
        .await?;
        let relay_worker = ManagedWorker::spawn(
            "ob-kftc-gateway-relay",
            "hete.open_banking.kftc_gateway_relay",
            &cfg.relay_worker_bin,
            cfg,
        )
        .await?;

        Ok(Arc::new(Self {
            query_worker,
            transfer_executor,
            relay_worker,
            data_root: cfg.data_root.clone(),
            gateway_audit: Mutex::new(Vec::new()),
            request_counter: AtomicU32::new(0),
            clock_override: cfg.clock_now,
            hmac_secret: DEFAULT_HMAC_SECRET.to_vec(),
        }))
    }

    /// Shuts down all 3 managed workers cleanly.
    pub async fn shutdown_all(&self) {
        self.query_worker.shutdown().await;
        self.transfer_executor.shutdown().await;
        self.relay_worker.shutdown().await;
    }

    fn current_sec(&self) -> u64 {
        self.clock_override.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(1_719_662_000)
        })
    }

    fn worker_for_operation(&self, op: &str) -> Option<&ManagedWorker> {
        match op {
            "real_name_inquiry" | "balance_inquiry" => Some(&self.query_worker),
            "withdraw_transfer"
            | "deposit_transfer"
            | "burn_stablecoin"
            | "settlement_reconcile" => Some(&self.transfer_executor),
            "kftc_relay" => Some(&self.relay_worker),
            _ => None,
        }
    }

    fn worker_by_name(&self, name: &str) -> Option<&ManagedWorker> {
        match name {
            "query_worker" | "ob-query-worker" => Some(&self.query_worker),
            "transfer_executor" | "ob-transfer-executor" => Some(&self.transfer_executor),
            "kftc_gateway_relay" | "ob-kftc-gateway-relay" => Some(&self.relay_worker),
            _ => None,
        }
    }
}

/// Builds the KFTC Open API `axum::Router`.
pub fn build_router(state: Arc<FacadeState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz_handler))
        .route("/oauth/2.0/token", post(token_handler))
        .route("/openapi/v1/transition", post(transition_handler))
        .route("/openapi/account/real_name", post(real_name_handler))
        .route("/openapi/account/balance", post(balance_handler))
        .route("/openapi/transfer/withdraw", post(withdraw_handler))
        .route("/openapi/transfer/deposit", post(deposit_handler))
        .route("/openapi/settlement/reconcile", post(reconcile_handler))
        .route("/openapi/kftc/relay", post(relay_handler))
        .with_state(state)
}

#[derive(Debug, Serialize, Deserialize)]
struct TokenClaims {
    pub sub: String,
    pub gov_hash: String,
    pub wallet_uuid: String,
    pub service_key: String,
    pub actor: String,
    pub scope: String,
    pub exp: u64,
}

#[derive(Debug, Deserialize)]
struct TokenRequestInput {
    #[serde(default)]
    pub grant_type: String,
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default)]
    pub rrn: Option<String>,
    #[serde(default)]
    pub origin_address: Option<String>,
    #[serde(default)]
    pub wallet_uuid: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn issue_token(secret: &[u8], claims: &TokenClaims) -> String {
    let header_b64 = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload_json = serde_json::to_vec(claims).unwrap_or_default();
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);
    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig = hmac_sha256(secret, signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
    format!("{signing_input}.{sig_b64}")
}

fn verify_token(secret: &[u8], headers: &HeaderMap, now: u64) -> Result<TokenClaims, String> {
    let raw_auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| "missing Authorization header".to_owned())?;
    let token = raw_auth
        .strip_prefix("Bearer ")
        .or_else(|| raw_auth.strip_prefix("bearer "))
        .ok_or_else(|| "Authorization must use Bearer scheme".to_owned())?;
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("malformed token format".into());
    };
    let signing_input = format!("{h}.{p}");
    let expected_sig = hmac_sha256(secret, signing_input.as_bytes());
    let provided_sig = URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| "invalid token signature encoding".to_owned())?;
    if !ct_eq(&expected_sig, &provided_sig) {
        return Err("invalid token HMAC signature".into());
    }
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(p)
        .map_err(|_| "invalid token payload encoding".to_owned())?;
    let claims: TokenClaims =
        serde_json::from_slice(&payload_bytes).map_err(|e| format!("invalid claims: {e}"))?;
    if claims.exp < now {
        return Err("token expired".into());
    }
    Ok(claims)
}

async fn healthz_handler(State(state): State<Arc<FacadeState>>) -> impl IntoResponse {
    let ping = r#"{"admin":"ping"}"#;
    let q = state.query_worker.send_json(ping).await;
    let t = state.transfer_executor.send_json(ping).await;
    let r = state.relay_worker.send_json(ping).await;

    let all_ok = q.as_ref().is_ok_and(|v| v["ok"] == true)
        && t.as_ref().is_ok_and(|v| v["ok"] == true)
        && r.as_ref().is_ok_and(|v| v["ok"] == true);

    let status = if all_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(json!({
            "ready": all_ok,
            "workers": {
                "query_worker": q.unwrap_or_else(|e| json!({"ok": false, "error": e.to_string()})),
                "transfer_executor": t.unwrap_or_else(|e| json!({"ok": false, "error": e.to_string()})),
                "kftc_gateway_relay": r.unwrap_or_else(|e| json!({"ok": false, "error": e.to_string()})),
            }
        })),
    )
}

async fn token_handler(
    State(state): State<Arc<FacadeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let content_type = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let input: TokenRequestInput = if content_type.contains("application/x-www-form-urlencoded") {
        let map: BTreeMap<String, String> = parse_form_urlencoded(&body);
        TokenRequestInput {
            grant_type: map.get("grant_type").cloned().unwrap_or_default(),
            client_id: map
                .get("client_id")
                .cloned()
                .unwrap_or_else(|| "kftc-user".into()),
            client_secret: map.get("client_secret").cloned().unwrap_or_default(),
            rrn: map.get("rrn").cloned(),
            origin_address: map.get("origin_address").cloned(),
            wallet_uuid: map.get("wallet_uuid").cloned(),
            scope: map.get("scope").cloned(),
            actor: map.get("actor").cloned(),
        }
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": format!("invalid token request: {e}")})),
                )
                    .into_response();
            }
        }
    };

    let _ = (&input.grant_type, &input.client_secret);
    let rrn = input.rrn.as_deref().unwrap_or("800101-1234567");
    let addr = input
        .origin_address
        .as_deref()
        .unwrap_or("Seoul, South Korea");
    let wallet_uuid = input
        .wallet_uuid
        .unwrap_or_else(|| "8fbc9234-789a-4123-bcde-56789abcdef0".into());
    let gov_hash = compute_gov_hash(rrn, addr);
    let service_key = derive_service_key(&gov_hash, &wallet_uuid);
    let actor = input.actor.unwrap_or_else(|| {
        if input.client_id.contains("inst") {
            "kftc-institution-gw".into()
        } else if input.client_id.contains("auditor") {
            "kftc-settlement-auditor".into()
        } else {
            "kftc-openapi-facade".into()
        }
    });
    let scope = input
        .scope
        .unwrap_or_else(|| "inquiry transfer settlement relay".into());
    let expires_in = 3600u64;
    let claims = TokenClaims {
        sub: input.client_id,
        gov_hash,
        wallet_uuid,
        service_key: service_key.clone(),
        actor,
        scope: scope.clone(),
        exp: state.current_sec() + expires_in,
    };
    let access_token = issue_token(&state.hmac_secret, &claims);

    (
        StatusCode::OK,
        Json(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": expires_in,
            "scope": scope,
            "service_key": service_key,
            "client_use_code": "T9912345",
        })),
    )
        .into_response()
}

fn parse_form_urlencoded(raw: &[u8]) -> BTreeMap<String, String> {
    let text = String::from_utf8_lossy(raw);
    let mut map = BTreeMap::new();
    for pair in text.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_owned(), v.replace('+', " "));
        }
    }
    map
}

async fn transition_handler(
    State(state): State<Arc<FacadeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let raw_str = String::from_utf8_lossy(&body);
    let val: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"rsp_code": "INVALID_JSON", "rsp_msg": e.to_string()})),
            )
                .into_response();
        }
    };
    let op = val
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or("unknown");

    let forced = headers.get("x-force-worker").and_then(|v| v.to_str().ok());
    let worker = match forced {
        Some(name) => state.worker_by_name(name),
        None => state.worker_for_operation(op),
    };
    let Some(worker) = worker else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"rsp_code": "UNKNOWN_OPERATION", "rsp_msg": format!("unsupported operation `{op}`")})),
        )
            .into_response();
    };

    dispatch_to_worker(&state, worker, raw_str.trim()).await
}

#[derive(Debug, Deserialize)]
struct RestRealNameBody {
    pub bank_code_std: String,
    pub account_num: String,
    #[serde(default)]
    pub tran_dtime: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RestBalanceBody {
    pub bank_code_std: String,
    pub account_num: String,
    #[serde(default)]
    pub tran_dtime: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RestTransferBody {
    pub bank_code_std: String,
    pub account_num: String,
    pub counterparty_account: String,
    pub amount: u128,
    #[serde(default = "default_currency")]
    pub currency: String,
}

fn default_currency() -> String {
    "KRW".into()
}

#[derive(Debug, Deserialize)]
struct RestReconcileBody {
    #[serde(default)]
    pub settlement_date: Option<String>,
    #[serde(default)]
    pub expected_total_supply: Option<u128>,
}

#[derive(Debug, Deserialize)]
struct RestRelayBody {
    pub kftc_payload: String,
}

fn resolve_policy_digest(headers: &HeaderMap, worker: &ManagedWorker) -> String {
    headers
        .get("x-pbea-policy-digest")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .unwrap_or_else(|| worker.initial_transition_digest.clone())
}

fn build_request_context(
    state: &FacadeState,
    headers: &HeaderMap,
    claims: &TokenClaims,
    worker: &ManagedWorker,
) -> RequestContext {
    let seq = state.request_counter.fetch_add(1, Ordering::Relaxed) + 1;
    let now = state.current_sec();
    RequestContext {
        request_id: format!("facade_req_{seq}"),
        expiry: now + 60,
        policy_digest: resolve_policy_digest(headers, worker),
        api_scope: claims.scope.clone(),
        request_timestamp: now,
        rate_limit_counter: 1,
    }
}

async fn real_name_handler(
    State(state): State<Arc<FacadeState>>,
    headers: HeaderMap,
    Json(body): Json<RestRealNameBody>,
) -> impl IntoResponse {
    let claims = match verify_token(&state.hmac_secret, &headers, state.current_sec()) {
        Ok(c) => c,
        Err(e) => return unauthorized_resp(e),
    };
    let req = OpenBankingRequest {
        actor: claims.actor.clone(),
        asset: body.account_num.clone(),
        operation: BankingOperation::RealNameInquiry,
        context: build_request_context(&state, &headers, &claims, &state.query_worker),
        payload: BankingPayload {
            bank_code_std: Some(body.bank_code_std),
            account_num: Some(body.account_num),
            tran_dtime: body.tran_dtime,
            requester_did: Some(claims.service_key),
            ..Default::default()
        },
    };
    dispatch_typed(&state, &state.query_worker, &req).await
}

async fn balance_handler(
    State(state): State<Arc<FacadeState>>,
    headers: HeaderMap,
    Json(body): Json<RestBalanceBody>,
) -> impl IntoResponse {
    let claims = match verify_token(&state.hmac_secret, &headers, state.current_sec()) {
        Ok(c) => c,
        Err(e) => return unauthorized_resp(e),
    };
    let req = OpenBankingRequest {
        actor: claims.actor.clone(),
        asset: body.account_num.clone(),
        operation: BankingOperation::BalanceInquiry,
        context: build_request_context(&state, &headers, &claims, &state.query_worker),
        payload: BankingPayload {
            bank_code_std: Some(body.bank_code_std),
            account_num: Some(body.account_num),
            tran_dtime: body.tran_dtime,
            requester_did: Some(claims.service_key),
            ..Default::default()
        },
    };
    dispatch_typed(&state, &state.query_worker, &req).await
}

async fn withdraw_handler(
    State(state): State<Arc<FacadeState>>,
    headers: HeaderMap,
    Json(body): Json<RestTransferBody>,
) -> impl IntoResponse {
    let claims = match verify_token(&state.hmac_secret, &headers, state.current_sec()) {
        Ok(c) => c,
        Err(e) => return unauthorized_resp(e),
    };
    let req = OpenBankingRequest {
        actor: claims.actor.clone(),
        asset: body.account_num.clone(),
        operation: BankingOperation::WithdrawTransfer,
        context: build_request_context(&state, &headers, &claims, &state.transfer_executor),
        payload: BankingPayload {
            bank_code_std: Some(body.bank_code_std),
            account_num: Some(body.account_num),
            counterparty_account: Some(body.counterparty_account),
            amount: Some(body.amount),
            currency: Some(body.currency),
            requester_did: Some(claims.service_key),
            ..Default::default()
        },
    };
    dispatch_typed(&state, &state.transfer_executor, &req).await
}

async fn deposit_handler(
    State(state): State<Arc<FacadeState>>,
    headers: HeaderMap,
    Json(body): Json<RestTransferBody>,
) -> impl IntoResponse {
    let claims = match verify_token(&state.hmac_secret, &headers, state.current_sec()) {
        Ok(c) => c,
        Err(e) => return unauthorized_resp(e),
    };
    let req = OpenBankingRequest {
        actor: claims.actor.clone(),
        asset: body.account_num.clone(),
        operation: BankingOperation::DepositTransfer,
        context: build_request_context(&state, &headers, &claims, &state.transfer_executor),
        payload: BankingPayload {
            bank_code_std: Some(body.bank_code_std),
            account_num: Some(body.account_num),
            counterparty_account: Some(body.counterparty_account),
            amount: Some(body.amount),
            currency: Some(body.currency),
            requester_did: Some(claims.service_key),
            ..Default::default()
        },
    };
    dispatch_typed(&state, &state.transfer_executor, &req).await
}

async fn reconcile_handler(
    State(state): State<Arc<FacadeState>>,
    headers: HeaderMap,
    Json(body): Json<RestReconcileBody>,
) -> impl IntoResponse {
    let claims = match verify_token(&state.hmac_secret, &headers, state.current_sec()) {
        Ok(c) => c,
        Err(e) => return unauthorized_resp(e),
    };
    let req = OpenBankingRequest {
        actor: claims.actor.clone(),
        asset: "daily-settlement".into(),
        operation: BankingOperation::SettlementReconcile,
        context: build_request_context(&state, &headers, &claims, &state.transfer_executor),
        payload: BankingPayload {
            settlement_date: body.settlement_date,
            expected_total_supply: body.expected_total_supply,
            ..Default::default()
        },
    };
    dispatch_typed(&state, &state.transfer_executor, &req).await
}

async fn relay_handler(
    State(state): State<Arc<FacadeState>>,
    headers: HeaderMap,
    Json(body): Json<RestRelayBody>,
) -> impl IntoResponse {
    let claims = match verify_token(&state.hmac_secret, &headers, state.current_sec()) {
        Ok(c) => c,
        Err(e) => return unauthorized_resp(e),
    };
    let req = OpenBankingRequest {
        actor: claims.actor.clone(),
        asset: "kftc-channel".into(),
        operation: BankingOperation::KftcRelay,
        context: build_request_context(&state, &headers, &claims, &state.relay_worker),
        payload: BankingPayload {
            kftc_payload: Some(body.kftc_payload),
            ..Default::default()
        },
    };
    dispatch_typed(&state, &state.relay_worker, &req).await
}

fn unauthorized_resp(msg: String) -> axum::response::Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"rsp_code": "ZTA_UNAUTH", "rsp_msg": msg})),
    )
        .into_response()
}

async fn dispatch_typed(
    state: &FacadeState,
    worker: &ManagedWorker,
    req: &OpenBankingRequest,
) -> axum::response::Response {
    let raw = match serde_json::to_string(req) {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"rsp_code": "SERIALIZE_ERR", "rsp_msg": e.to_string()})),
            )
                .into_response();
        }
    };
    dispatch_to_worker(state, worker, &raw).await
}

async fn dispatch_to_worker(
    state: &FacadeState,
    worker: &ManagedWorker,
    raw_json_line: &str,
) -> axum::response::Response {
    match worker.send_json(raw_json_line).await {
        Ok(val) => {
            if worker.protocol_id == "hete.open_banking.transfer_executor"
                && val.pointer("/outcome/kind").and_then(Value::as_str) == Some("commit")
            {
                let _ = crate::storage::sync_readonly_links(&state.data_root);
            }
            let kind = val
                .pointer("/outcome/kind")
                .and_then(Value::as_str)
                .unwrap_or("abort");
            let status = match kind {
                "commit" => StatusCode::OK,
                "reject" | "quarantine" => StatusCode::FORBIDDEN,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            (status, Json(val)).into_response()
        }
        Err(WorkerRpcError::Terminated {
            worker: w,
            exit_code,
            signal,
        }) => {
            let entry = json!({
                "rsp_code": "ZTA_WORKER_TERMINATED",
                "worker": w,
                "exit_code": exit_code,
                "signal": signal,
            });
            state.gateway_audit.lock().await.push(entry.clone());
            (StatusCode::BAD_GATEWAY, Json(entry)).into_response()
        }
        Err(WorkerRpcError::Io { worker: w, detail }) => {
            let entry = json!({
                "rsp_code": "ZTA_WORKER_IO_ERR",
                "worker": w,
                "detail": detail,
            });
            state.gateway_audit.lock().await.push(entry.clone());
            (StatusCode::BAD_GATEWAY, Json(entry)).into_response()
        }
    }
}

fn binding_mode_flag(m: BindingMode) -> &'static str {
    match m {
        BindingMode::Unbound => "unbound",
        BindingMode::WholePolicy => "whole-policy",
        BindingMode::PlanBound => "plan-bound",
    }
}

fn blame_mode_flag(m: BlameMode) -> &'static str {
    match m {
        BlameMode::LegacyDigestCounted => "legacy-digest-counted",
        BlameMode::NoBlame => "no-blame",
    }
}

fn os_backend_flag(c: OsBackendChoice) -> &'static str {
    match c {
        OsBackendChoice::Auto => "auto",
        OsBackendChoice::Linux => "linux",
        OsBackendChoice::Openbsd => "openbsd",
        OsBackendChoice::NoopTestOnly => "noop-test-only",
    }
}
