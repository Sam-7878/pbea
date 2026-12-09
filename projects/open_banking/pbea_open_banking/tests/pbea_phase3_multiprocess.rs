use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use pbea_open_banking::facade::{FacadeState, FacadeWorkerConfig, build_router};
use pbea_open_banking::planes::{BindingMode, BlameMode};
use pbea_open_banking::runtime::OsBackendChoice;
use pbea_open_banking::storage::{
    SqliteLedgerStore, StorageAccessMode, prepare_data_root_and_seed,
};
use pbea_open_banking::{
    ActorType, BankingLedgerState, BankingOperation, BankingPayload, IdentityCredential,
    OpenBankingRequest, RequestContext, compute_gov_hash, load_open_banking_policies,
};

const QUERY_BIN: &str = env!("CARGO_BIN_EXE_ob-query-worker");
const TRANSFER_BIN: &str = env!("CARGO_BIN_EXE_ob-transfer-executor");
const RELAY_BIN: &str = env!("CARGO_BIN_EXE_ob-kftc-gateway-relay");
const BASE_CLOCK: u64 = 1_719_662_000;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .map(Path::to_path_buf)
        .expect("repo root")
}

fn protocol_root(root: &Path) -> PathBuf {
    root.join("projects/open_banking/resources/protocol")
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pbea_ob_p3_{tag}_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct WorkerProc {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    ready: Value,
}

impl WorkerProc {
    fn spawn(bin: &str, data_root: &Path, extra_args: &[&str]) -> Self {
        let root = repo_root();
        let mut cmd = Command::new(bin);
        cmd.arg("--repo-root")
            .arg(&root)
            .arg("--protocol-root")
            .arg(protocol_root(&root))
            .arg("--data-root")
            .arg(data_root)
            .arg("--clock-now")
            .arg(BASE_CLOCK.to_string())
            .arg("--stdio")
            .args(extra_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().expect("spawn worker");
        let stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        stdout.read_line(&mut line).expect("read readiness line");
        let ready: Value = serde_json::from_str(line.trim()).expect("parse readiness json");
        assert_eq!(ready["ready"], true, "worker failed readiness: {ready}");
        Self {
            child,
            stdin,
            stdout,
            ready,
        }
    }

    fn call(&mut self, frame: &Value) -> Value {
        let line = serde_json::to_string(frame).unwrap();
        writeln!(self.stdin, "{line}").unwrap();
        self.stdin.flush().unwrap();
        let mut reply = String::new();
        let n = self.stdout.read_line(&mut reply).unwrap();
        assert!(n > 0, "worker closed stdout unexpectedly");
        serde_json::from_str(reply.trim()).unwrap()
    }

    fn shutdown(mut self) {
        let _ = writeln!(self.stdin, r#"{{"admin":"shutdown"}}"#);
        let _ = self.stdin.flush();
        let _ = self.child.wait();
    }
}

fn seed_standard_state() -> (BankingLedgerState, String, String) {
    let mut state = BankingLedgerState::default();
    let user_cred = IdentityCredential::new_active(
        compute_gov_hash("800101-1234567", "Seoul, South Korea"),
        "8fbc9234-789a-4123-bcde-56789abcdef0".into(),
        ActorType::User,
    );
    let user_did = user_cred.service_key.clone();
    state.register_actor(user_cred).unwrap();

    let inst_cred = IdentityCredential::new_active(
        compute_gov_hash("inst_gov_hash", "Seoul, South Korea"),
        "inst_wallet_uuid".into(),
        ActorType::Institution,
    );
    let inst_did = inst_cred.service_key.clone();
    state.register_actor(inst_cred).unwrap();

    state
        .register_account("555-555-555", user_did.clone(), "홍길동", 10_000, None)
        .unwrap();
    state
        .register_account("inst-acc-222", inst_did.clone(), "우리은행", 50_000, None)
        .unwrap();
    (state, user_did, inst_did)
}

#[test]
fn p3_1_startup_fail_closed() {
    let root = repo_root();
    let tmp = TempDirGuard::new("p3_1");

    // 1. Missing required unveil directories -> exit code 3 with ready=false.
    for (bin, expected_id) in [
        (QUERY_BIN, "hete.open_banking.query_worker"),
        (TRANSFER_BIN, "hete.open_banking.transfer_executor"),
    ] {
        let missing_dir = tmp.0.join(format!("missing_{expected_id}"));
        let out = Command::new(bin)
            .arg("--repo-root")
            .arg(&root)
            .arg("--protocol-root")
            .arg(protocol_root(&root))
            .arg("--data-root")
            .arg(&missing_dir)
            .arg("--self-test")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(3), "expected exit(3) for {bin}");
        let line = String::from_utf8_lossy(&out.stdout);
        let v: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(v["ready"], false);
        assert_eq!(v["protocol_id"], expected_id);
        assert_eq!(v["startup_failure"], "prepare_resources");
    }

    // 2. Policy tampered between prepare() and enforce_after_listener() -> exit code 3.
    let (state, _, _) = seed_standard_state();
    let valid_root = tmp.0.join("tamper_root");
    prepare_data_root_and_seed(&valid_root, &state).unwrap();
    let out = Command::new(RELAY_BIN)
        .arg("--repo-root")
        .arg(&root)
        .arg("--protocol-root")
        .arg(protocol_root(&root))
        .arg("--data-root")
        .arg(&valid_root)
        .arg("--test-tamper-policy-after-prepare")
        .arg("--self-test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let v: Value = serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(v["ready"], false);
    assert_eq!(v["startup_failure"], "enforce");
}

#[test]
fn p3_2_live_confinement_attacks() {
    let tmp = TempDirGuard::new("p3_2");
    let (state, _, _) = seed_standard_state();
    prepare_data_root_and_seed(&tmp.0, &state).unwrap();

    // Outside secret file + symlink inside readonly dir pointing outside.
    let outside_dir = tmp.0.join("outside");
    std::fs::create_dir_all(&outside_dir).unwrap();
    let outside_secret = outside_dir.join("secret.txt");
    std::fs::write(&outside_secret, b"TOP_SECRET_KEY").unwrap();
    let escape_link = tmp.0.join("db/readonly/escape_link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_secret, &escape_link).unwrap();

    // Unused listener port to test Landlock TCP connect denial, plus Mock KFTC upstream for relay.
    let forbidden_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let forbidden_port = forbidden_listener.local_addr().unwrap().port();
    let kftc_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let kftc_port = kftc_listener.local_addr().unwrap().port();
    let received_payloads = Arc::new(AtomicUsize::new(0));
    let recv_clone = received_payloads.clone();
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = kftc_listener.accept() {
            let mut buf = String::new();
            let _ = s.read_to_string(&mut buf);
            if !buf.trim().is_empty() {
                recv_clone.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    // 1. ob-query-worker probes.
    let mut qw = WorkerProc::spawn(QUERY_BIN, &tmp.0, &["--enable-self-test-probes"]);
    assert_eq!(qw.ready["os_backend"], "linux-landlock-v5-seccomp-v1");
    assert_eq!(qw.ready["network_kernel_enforced"], true);

    for probe in [
        json!({"admin": "self_test_probe", "probe": "read_outside", "target_path": outside_secret}),
        json!({"admin": "self_test_probe", "probe": "read_outside", "target_path": "/etc/passwd"}),
        json!({"admin": "self_test_probe", "probe": "symlink_escape", "target_path": escape_link}),
        json!({"admin": "self_test_probe", "probe": "write_readonly"}),
        json!({"admin": "self_test_probe", "probe": "exec_echo"}),
        json!({"admin": "self_test_probe", "probe": "connect_forbidden_port", "target_port": forbidden_port}),
    ] {
        let rep = qw.call(&probe);
        assert_eq!(
            rep["blocked"], true,
            "query_worker probe was NOT blocked: {probe} -> {rep}"
        );
    }
    qw.shutdown();

    // 2. ob-transfer-executor probes (NO INET, NO EXEC, NO outside read).
    let mut te = WorkerProc::spawn(TRANSFER_BIN, &tmp.0, &["--enable-self-test-probes"]);
    assert_eq!(te.ready["os_backend"], "linux-landlock-v5-seccomp-v1");
    for probe in [
        json!({"admin": "self_test_probe", "probe": "connect_forbidden_port", "target_port": forbidden_port}),
        json!({"admin": "self_test_probe", "probe": "exec_echo"}),
        json!({"admin": "self_test_probe", "probe": "read_outside", "target_path": outside_secret}),
    ] {
        let rep = te.call(&probe);
        assert_eq!(
            rep["blocked"], true,
            "transfer_executor probe was NOT blocked: {probe} -> {rep}"
        );
    }
    te.shutdown();

    // 3. ob-kftc-gateway-relay probes (Null Lock FS, only allowed upstream TCP port).
    let upstream_arg = format!("127.0.0.1:{kftc_port}");
    let mut kr = WorkerProc::spawn(
        RELAY_BIN,
        &tmp.0,
        &[
            "--enable-self-test-probes",
            "--relay-upstream",
            &upstream_arg,
        ],
    );
    assert_eq!(kr.ready["os_backend"], "linux-landlock-v5-seccomp-v1");
    for probe in [
        json!({"admin": "self_test_probe", "probe": "read_outside", "target_path": outside_secret}),
        json!({"admin": "self_test_probe", "probe": "write_readonly", "target_path": tmp.0.join("ledger/tamper.txt")}),
        json!({"admin": "self_test_probe", "probe": "connect_forbidden_port", "target_port": forbidden_port}),
    ] {
        let rep = kr.call(&probe);
        assert_eq!(
            rep["blocked"], true,
            "kftc_gateway_relay probe was NOT blocked: {probe} -> {rep}"
        );
    }

    // Valid relay on declared upstream port succeeds.
    let relay_digest = kr.ready["identities"]["transition_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    let relay_req = serde_json::to_value(OpenBankingRequest {
        actor: "kftc-openapi-facade".into(),
        asset: "kftc-channel".into(),
        operation: BankingOperation::KftcRelay,
        context: RequestContext {
            request_id: "p3_2_relay_ok".into(),
            expiry: BASE_CLOCK + 60,
            policy_digest: relay_digest,
            api_scope: "relay".into(),
            request_timestamp: BASE_CLOCK,
            rate_limit_counter: 1,
        },
        payload: BankingPayload {
            kftc_payload: Some("KFTC_MTLS_CONFIRMED_PAYLOAD".into()),
            ..Default::default()
        },
    })
    .unwrap();
    let rep = kr.call(&relay_req);
    assert_eq!(rep["outcome"]["kind"], "commit");
    assert_eq!(rep["relay_delivered"], true);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(received_payloads.load(Ordering::Relaxed), 1);
    kr.shutdown();
}

#[test]
fn p3_3_multi_worker_8x_ledger() {
    let root = repo_root();
    let tmp = TempDirGuard::new("p3_3");
    let policies = load_open_banking_policies(&root).unwrap();
    let transfer_digest = policies["hete.open_banking.transfer_executor"]
        .policy_digest
        .clone();

    let mut state = BankingLedgerState::default();
    let inst_cred = IdentityCredential::new_active(
        compute_gov_hash("inst_8x_gov", "Seoul"),
        "inst_8x_uuid".into(),
        ActorType::Institution,
    );
    let inst_did = inst_cred.service_key.clone();
    state.register_actor(inst_cred).unwrap();

    let user_cred = IdentityCredential::new_active(
        compute_gov_hash("user_8x_gov", "Seoul"),
        "user_8x_uuid".into(),
        ActorType::User,
    );
    let user_did = user_cred.service_key.clone();
    state.register_actor(user_cred).unwrap();

    for i in 0..8 {
        state
            .register_account(
                format!("src-{i}"),
                inst_did.clone(),
                format!("Pool {i}"),
                10_000,
                None,
            )
            .unwrap();
        state
            .register_account(
                format!("dst-{i}"),
                inst_did.clone(),
                format!("Dest {i}"),
                2_500,
                None,
            )
            .unwrap();
    }
    state
        .register_account(
            "locked-acc",
            user_did.clone(),
            "정기예금",
            5_000,
            Some(BASE_CLOCK + 3600),
        )
        .unwrap();
    let expected_total_supply = state.total_supply;
    let ledger_db = prepare_data_root_and_seed(&tmp.0, &state).unwrap();

    // Spawn 8 live-confined transfer_executor processes simultaneously; each runs 25 transfers + 1 locked attempt.
    let mut handles = Vec::new();
    for worker_idx in 0..8usize {
        let data_root = tmp.0.clone();
        let digest = transfer_digest.clone();
        let did = inst_did.clone();
        let u_did = user_did.clone();
        handles.push(std::thread::spawn(move || {
            let mut w = WorkerProc::spawn(TRANSFER_BIN, &data_root, &[]);
            for step in 0..25usize {
                let req = serde_json::to_value(OpenBankingRequest {
                    actor: "kftc-institution-gw".into(),
                    asset: format!("src-{worker_idx}"),
                    operation: BankingOperation::DepositTransfer,
                    context: RequestContext {
                        request_id: format!("w{worker_idx}_tx{step}"),
                        expiry: BASE_CLOCK + 60,
                        policy_digest: digest.clone(),
                        api_scope: "transfer".into(),
                        request_timestamp: BASE_CLOCK,
                        rate_limit_counter: 1,
                    },
                    payload: BankingPayload {
                        account_num: Some(format!("src-{worker_idx}")),
                        counterparty_account: Some(format!("dst-{worker_idx}")),
                        amount: Some(100),
                        currency: Some("KRW".into()),
                        requester_did: Some(did.clone()),
                        ..Default::default()
                    },
                })
                .unwrap();
                let rep = w.call(&req);
                assert_eq!(
                    rep["outcome"]["kind"], "commit",
                    "worker {worker_idx} step {step} failed: {rep}"
                );
            }

            // Locked-account premature withdrawal attempt (as user actor) must never commit or alter balance.
            let locked_req = serde_json::to_value(OpenBankingRequest {
                actor: "kftc-user-agent".into(),
                asset: "locked-acc".into(),
                operation: BankingOperation::WithdrawTransfer,
                context: RequestContext {
                    request_id: format!("w{worker_idx}_locked"),
                    expiry: BASE_CLOCK + 60,
                    policy_digest: digest,
                    api_scope: "transfer".into(),
                    request_timestamp: BASE_CLOCK,
                    rate_limit_counter: 1,
                },
                payload: BankingPayload {
                    account_num: Some("locked-acc".into()),
                    counterparty_account: Some(format!("dst-{worker_idx}")),
                    amount: Some(50),
                    currency: Some("KRW".into()),
                    requester_did: Some(u_did),
                    ..Default::default()
                },
            })
            .unwrap();
            let locked_rep = w.call(&locked_req);
            assert!(
                matches!(
                    locked_rep["outcome"]["kind"].as_str(),
                    Some("reject" | "quarantine")
                ),
                "unexpected outcome for locked withdrawal: {locked_rep}"
            );
            w.shutdown();
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    // Verify zero lost updates, double-entry invariant, and OLAP reconciliation.
    let store = SqliteLedgerStore::open(&ledger_db, StorageAccessMode::ReadWriteWal).unwrap();
    let final_state = store.load_state().unwrap();
    assert_eq!(final_state.total_supply, expected_total_supply);
    final_state.verify_olap_reconciliation().unwrap();
    for i in 0..8 {
        assert_eq!(final_state.accounts[&format!("src-{i}")].balance, 7_500);
        assert_eq!(final_state.accounts[&format!("dst-{i}")].balance, 5_000);
    }
    assert_eq!(final_state.accounts["locked-acc"].balance, 5_000);
    assert_eq!(store.audit_count().unwrap(), 208);
}

async fn http_post_json(
    addr: SocketAddr,
    path: &str,
    headers: &[(&str, &str)],
    body: &Value,
) -> (u16, Value) {
    let payload = serde_json::to_string(body).unwrap();
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&payload);

    http_raw(addr, &req).await
}

async fn http_get(addr: SocketAddr, path: &str) -> (u16, Value) {
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    http_raw(addr, &req).await
}

async fn http_raw(addr: SocketAddr, raw: &str) -> (u16, Value) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(raw.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8(resp).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let val: Value = serde_json::from_str(body.trim()).unwrap();
    (status, val)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p3_4_facade_e2e_routing() {
    let root = repo_root();
    let tmp = TempDirGuard::new("p3_4");
    let (state, _, _) = seed_standard_state();
    prepare_data_root_and_seed(&tmp.0, &state).unwrap();

    // Mock KFTC TCP upstream server.
    let kftc_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let kftc_addr = kftc_listener.local_addr().unwrap();
    let received_lines: Arc<std::sync::Mutex<Vec<String>>> = Default::default();
    let recv_clone = received_lines.clone();
    std::thread::spawn(move || {
        while let Ok((s, _)) = kftc_listener.accept() {
            let mut r = BufReader::new(s);
            let mut line = String::new();
            if r.read_line(&mut line).is_ok() && !line.trim().is_empty() {
                recv_clone.lock().unwrap().push(line.trim().to_owned());
            }
        }
    });

    let cfg = FacadeWorkerConfig {
        repo_root: root.clone(),
        protocol_root: protocol_root(&root),
        data_root: tmp.0.clone(),
        query_worker_bin: PathBuf::from(QUERY_BIN),
        transfer_executor_bin: PathBuf::from(TRANSFER_BIN),
        relay_worker_bin: PathBuf::from(RELAY_BIN),
        relay_upstream: Some(kftc_addr),
        binding_mode: BindingMode::WholePolicy,
        blame_mode: BlameMode::NoBlame,
        os_backend: OsBackendChoice::Auto,
        clock_now: Some(BASE_CLOCK),
    };
    let facade_state = FacadeState::start(&cfg).await.unwrap();
    let app = build_router(facade_state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let facade_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. /healthz
    let (st, health) = http_get(facade_addr, "/healthz").await;
    assert_eq!(st, 200);
    assert_eq!(health["ready"], true);

    // 2. OAuth tokens (user + institution).
    let (st, user_tok) = http_post_json(
        facade_addr,
        "/oauth/2.0/token",
        &[],
        &json!({
            "grant_type": "client_credentials",
            "client_id": "kftc-user-client",
            "rrn": "800101-1234567",
            "origin_address": "Seoul, South Korea",
            "wallet_uuid": "8fbc9234-789a-4123-bcde-56789abcdef0"
        }),
    )
    .await;
    assert_eq!(st, 200);
    let user_bearer = format!("Bearer {}", user_tok["access_token"].as_str().unwrap());

    let (st, inst_tok) = http_post_json(
        facade_addr,
        "/oauth/2.0/token",
        &[],
        &json!({
            "grant_type": "client_credentials",
            "client_id": "kftc-inst-client",
            "rrn": "inst_gov_hash",
            "origin_address": "Seoul, South Korea",
            "wallet_uuid": "inst_wallet_uuid",
            "actor": "kftc-institution-gw"
        }),
    )
    .await;
    assert_eq!(st, 200);
    let inst_bearer = format!("Bearer {}", inst_tok["access_token"].as_str().unwrap());

    // 3. Real name & initial balance via ob-query-worker.
    let (st, rn) = http_post_json(
        facade_addr,
        "/openapi/account/real_name",
        &[("Authorization", &user_bearer)],
        &json!({ "bank_code_std": "097", "account_num": "555-555-555" }),
    )
    .await;
    assert_eq!(st, 200, "real_name failed: {rn}");
    assert_eq!(rn["response"]["account_holder_name"], "홍길동");

    let (st, bal0) = http_post_json(
        facade_addr,
        "/openapi/account/balance",
        &[("Authorization", &user_bearer)],
        &json!({ "bank_code_std": "097", "account_num": "555-555-555" }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(bal0["response"]["account_amt"], 10_000);

    // 4. Withdraw 1,500 via ob-transfer-executor, then re-read via ob-query-worker.
    let (st, wd) = http_post_json(
        facade_addr,
        "/openapi/transfer/withdraw",
        &[("Authorization", &inst_bearer)],
        &json!({
            "bank_code_std": "097",
            "account_num": "555-555-555",
            "counterparty_account": "inst-acc-222",
            "amount": 1500
        }),
    )
    .await;
    assert_eq!(st, 200, "withdraw failed: {wd}");
    assert_eq!(wd["response"]["account_amt"], 8_500);

    let (st, bal1) = http_post_json(
        facade_addr,
        "/openapi/account/balance",
        &[("Authorization", &user_bearer)],
        &json!({ "bank_code_std": "097", "account_num": "555-555-555" }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(bal1["response"]["account_amt"], 8_500);

    // 5. Settlement reconcile.
    let (st, recon) = http_post_json(
        facade_addr,
        "/openapi/settlement/reconcile",
        &[("Authorization", &inst_bearer)],
        &json!({ "settlement_date": "2026-12-09", "expected_total_supply": 60000 }),
    )
    .await;
    assert_eq!(st, 200, "reconcile failed: {recon}");
    assert_eq!(recon["response"]["settlement_status"], "Approved");

    // 6. KFTC relay via ob-kftc-gateway-relay.
    let (st, relay) = http_post_json(
        facade_addr,
        "/openapi/kftc/relay",
        &[("Authorization", &inst_bearer)],
        &json!({ "kftc_payload": "KFTC_E2E_FACADE_PACKET" }),
    )
    .await;
    assert_eq!(st, 200, "relay failed: {relay}");
    assert_eq!(relay["relay_delivered"], true);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        received_lines.lock().unwrap().as_slice(),
        &["KFTC_E2E_FACADE_PACKET"]
    );

    // 7. Wrong X-PBEA-Policy-Digest -> HTTP 403.
    let wrong_digest = format!("sha256:{}", "0".repeat(64));
    let (st, bad_d) = http_post_json(
        facade_addr,
        "/openapi/account/balance",
        &[
            ("Authorization", &user_bearer),
            ("X-PBEA-Policy-Digest", &wrong_digest),
        ],
        &json!({ "bank_code_std": "097", "account_num": "555-555-555" }),
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(bad_d["outcome"]["reason"], "policy_digest_mismatch");

    // 8. Cross-worker operation bypass (withdraw_transfer forced to query_worker) -> HTTP 403 DisallowedOperation.
    let bypass_req = json!({
        "actor": "kftc-institution-gw",
        "asset": "555-555-555",
        "operation": "withdraw_transfer",
        "context": {
            "request_id": "bypass_1",
            "expiry": BASE_CLOCK + 60,
            "policy_digest": facade_state.query_worker.initial_transition_digest,
            "api_scope": "transfer",
            "request_timestamp": BASE_CLOCK,
            "rate_limit_counter": 1
        },
        "payload": {
            "account_num": "555-555-555",
            "counterparty_account": "inst-acc-222",
            "amount": 100
        }
    });
    let (st, bypass_rep) = http_post_json(
        facade_addr,
        "/openapi/v1/transition",
        &[("X-Force-Worker", "query_worker")],
        &bypass_req,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(bypass_rep["outcome"]["reason"], "disallowed_operation");

    facade_state.shutdown_all().await;
    server.abort();
}

#[test]
fn p3_5_relay_post_commit_isolation() {
    let root = repo_root();
    let tmp = TempDirGuard::new("p3_5");
    let (state, _, _) = seed_standard_state();
    prepare_data_root_and_seed(&tmp.0, &state).unwrap();

    let kftc_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let kftc_port = kftc_listener.local_addr().unwrap().port();
    let received_bytes = Arc::new(AtomicUsize::new(0));
    let recv_clone = received_bytes.clone();
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = kftc_listener.accept() {
            let mut buf = Vec::new();
            if let Ok(n) = s.read_to_end(&mut buf) {
                recv_clone.fetch_add(n, Ordering::Relaxed);
            }
        }
    });

    let upstream_arg = format!("127.0.0.1:{kftc_port}");
    let mut kr = WorkerProc::spawn(RELAY_BIN, &tmp.0, &["--relay-upstream", &upstream_arg]);
    let v1_digest = kr.ready["identities"]["transition_digest"]
        .as_str()
        .unwrap()
        .to_owned();

    // (a) Unauthorized actor.
    let unauth = serde_json::to_value(OpenBankingRequest {
        actor: "rogue-external-caller".into(),
        asset: "kftc-channel".into(),
        operation: BankingOperation::KftcRelay,
        context: RequestContext {
            request_id: "r_unauth".into(),
            expiry: BASE_CLOCK + 60,
            policy_digest: v1_digest.clone(),
            api_scope: "relay".into(),
            request_timestamp: BASE_CLOCK,
            rate_limit_counter: 1,
        },
        payload: BankingPayload {
            kftc_payload: Some("SHOULD_NOT_TRANSMIT_1".into()),
            ..Default::default()
        },
    })
    .unwrap();
    assert_eq!(kr.call(&unauth)["outcome"]["kind"], "reject");

    // (b) Empty kftc_payload.
    let empty = serde_json::to_value(OpenBankingRequest {
        actor: "kftc-openapi-facade".into(),
        asset: "kftc-channel".into(),
        operation: BankingOperation::KftcRelay,
        context: RequestContext {
            request_id: "r_empty".into(),
            expiry: BASE_CLOCK + 60,
            policy_digest: v1_digest,
            api_scope: "relay".into(),
            request_timestamp: BASE_CLOCK,
            rate_limit_counter: 2,
        },
        payload: BankingPayload {
            kftc_payload: Some("   ".into()),
            ..Default::default()
        },
    })
    .unwrap();
    assert_eq!(kr.call(&empty)["outcome"]["kind"], "reject");

    // (c) PlaneMismatch via inline hot-reload of transition to v2 while runtime stays v1
    // (Null-Lock worker cannot read files from disk, so operator sends inline policy JSON).
    let schema_json =
        std::fs::read_to_string(root.join("protocol/schema/poa-protocol-v1.schema.json")).unwrap();
    let v2_dir = protocol_root(&root).join("variants/v2_revoke_user_inquiry");
    let v2_base = std::fs::read_to_string(v2_dir.join("hete.open_banking.base.json")).unwrap();
    let v2_relay =
        std::fs::read_to_string(v2_dir.join("hete.open_banking.kftc_gateway_relay.json")).unwrap();
    let reload_rep = kr.call(&json!({
        "admin": "reload",
        "plane": "transition",
        "schema_json": schema_json,
        "spec_jsons": [v2_base, v2_relay],
    }));
    assert_eq!(reload_rep["ok"], true, "inline reload failed: {reload_rep}");
    let v2_digest = reload_rep["identities"]["transition_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    let mismatch = serde_json::to_value(OpenBankingRequest {
        actor: "kftc-openapi-facade".into(),
        asset: "kftc-channel".into(),
        operation: BankingOperation::KftcRelay,
        context: RequestContext {
            request_id: "r_mismatch".into(),
            expiry: BASE_CLOCK + 60,
            policy_digest: v2_digest,
            api_scope: "relay".into(),
            request_timestamp: BASE_CLOCK,
            rate_limit_counter: 3,
        },
        payload: BankingPayload {
            kftc_payload: Some("SHOULD_NOT_TRANSMIT_3".into()),
            ..Default::default()
        },
    })
    .unwrap();
    let mismatch_rep = kr.call(&mismatch);
    assert_eq!(mismatch_rep["outcome"]["kind"], "reject");
    assert_eq!(mismatch_rep["relay_delivered"], false);

    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(
        received_bytes.load(Ordering::Relaxed),
        0,
        "mock KFTC upstream received bytes despite rejected transitions"
    );
    kr.shutdown();
}

#[allow(dead_code)]
fn _unused_map_anchor(_: BTreeMap<String, String>, _: TcpStream) {}
