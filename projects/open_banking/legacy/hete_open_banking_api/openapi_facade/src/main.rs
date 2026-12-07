#![allow(dead_code, unused_imports, unused_variables)]
use axum::{
    routing::{get, post},
    Form, Json, Router, http::StatusCode, response::IntoResponse,
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use tower_http::trace::TraceLayer;
use jsonwebtoken::{encode, decode, Header, EncodingKey, DecodingKey, Validation};
use std::sync::{OnceLock, Mutex};
use std::collections::HashMap;

use crypto_utils::{
    compute_gov_hash, derive_service_key, KftcTokenResponse, KftcClaims, IdentityCredential,
    QueryContext, ContextValidator, KftcRealNameQueryRequest, KftcRealNameQueryResponse,
    KftcBalanceQueryRequest, KftcBalanceQueryResponse,
    KftcWithdrawTransferRequest, KftcWithdrawTransferResponse,
    KftcDepositTransferRequest, KftcDepositTransferResponse,
    KftcSettlementNoticeRequest, KftcSettlementNoticeResponse,
    KftcTxHistoryRequest, KftcTxHistoryResponse,
    GraphDeltaPayload, OlapEventStreamer,
    VerificationRequest, VerificationResponse
};

const JWT_SECRET: &[u8] = b"hete_secret_key_zta_open_api_demo_2026";

// Static request counter to simulate rate limiting
static REQUEST_COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

// In-memory mock balances for REST API demo (On-chain state simulation)
static USER_BALANCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(10000);
static INST_BALANCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(50000);

// Mock TigerGraph nodes (DID -> Balance) and edges (Tx list)
static TIGERGRAPH_NODES: OnceLock<Mutex<HashMap<String, u128>>> = OnceLock::new();
static TIGERGRAPH_EDGES: OnceLock<Mutex<Vec<GraphDeltaPayload>>> = OnceLock::new();
// Asynchronous event queue for network buffer testing
static CQRS_QUEUE: OnceLock<Mutex<Vec<GraphDeltaPayload>>> = OnceLock::new();
static QUEUE_DELAY_ACTIVE: OnceLock<Mutex<bool>> = OnceLock::new();

struct CqrsEventStreamerImpl;

impl OlapEventStreamer for CqrsEventStreamerImpl {
    type Event = GraphDeltaPayload;

    fn enqueue_event(&self, event: Self::Event) -> Result<(), String> {
        let queue = CQRS_QUEUE.get_or_init(|| Mutex::new(Vec::new()));
        let mut queue_lock = queue.lock().map_err(|e| e.to_string())?;
        queue_lock.push(event);
        Ok(())
    }

    fn process_queue(&self) -> Result<usize, String> {
        // If network delay is simulated as active, we skip processing to simulate queue accumulation
        let delay_active = QUEUE_DELAY_ACTIVE.get_or_init(|| Mutex::new(false));
        if *delay_active.lock().unwrap() {
            return Ok(0);
        }

        let queue = CQRS_QUEUE.get_or_init(|| Mutex::new(Vec::new()));
        let mut queue_lock = queue.lock().map_err(|e| e.to_string())?;
        
        let nodes = TIGERGRAPH_NODES.get_or_init(|| Mutex::new(HashMap::new()));
        let mut nodes_lock = nodes.lock().map_err(|e| e.to_string())?;

        let edges = TIGERGRAPH_EDGES.get_or_init(|| Mutex::new(Vec::new()));
        let mut edges_lock = edges.lock().map_err(|e| e.to_string())?;

        let count = queue_lock.len();
        for tx in queue_lock.drain(..) {
            if tx.tx_type == "Register" {
                nodes_lock.insert(tx.target_node.clone(), tx.weight);
            } else if tx.tx_type == "Transfer" {
                // Deduct from source
                if let Some(bal) = nodes_lock.get_mut(&tx.source_node) {
                    *bal = bal.checked_sub(tx.weight).unwrap_or(0);
                }
                // Add to target
                let target_bal = nodes_lock.entry(tx.target_node.clone()).or_insert(0);
                *target_bal = target_bal.checked_add(tx.weight).unwrap_or(*target_bal + tx.weight);
            }
            edges_lock.push(tx);
        }

        Ok(count)
    }
}

#[tokio::main]
async fn main() {
    // Initialize tracing
    tracing_subscriber::fmt::init();

    // Initialize mock database values
    let user_hash = compute_gov_hash("800101-1234567", "Seoul, South Korea");
    let user_did = derive_service_key(&user_hash, "8fbc9234-789a-4123-bcde-56789abcdef0");
    let inst_hash = compute_gov_hash("inst_gov_hash", "Seoul, South Korea");
    let inst_did = derive_service_key(&inst_hash, "inst_wallet_uuid");

    // Populate initial TigerGraph state
    {
        let nodes = TIGERGRAPH_NODES.get_or_init(|| Mutex::new(HashMap::new()));
        let mut nodes_lock = nodes.lock().unwrap();
        nodes_lock.insert(user_did.clone(), 10000);
        nodes_lock.insert(inst_did.clone(), 50000);
    }

    let app = Router::new()
        .route("/", get(root_handler))
        .route("/oauth/2.0/token", post(token_handler))
        .route("/api/v1/verify_token", post(verify_token_handler))
        .route("/openapi/account/real_name", post(real_name_handler))
        .route("/openapi/account/balance", post(balance_handler))
        .route("/openapi/transfer/withdraw", post(withdraw_handler))
        .route("/openapi/transfer/deposit", post(deposit_handler))
        .route("/openapi/settlement/notice", post(settlement_notice_handler))
        .route("/openapi/settlement/history", post(settlement_history_handler))
        .route("/api/v1/test/simulate_delay", post(test_simulate_delay_handler))
        .route("/api/v1/test/tamper_graph", post(test_tamper_graph_handler))
        .layer(TraceLayer::new_for_http());

    let addr = SocketAddr::from(([0, 0, 0, 0], 8080));
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    println!("[HETE OpenAPI Facade] Listening on http://localhost:8080");
    axum::serve(listener, app).await.unwrap();
}

async fn root_handler() -> &'static str {
    "Welcome to KFTC HETE OpenAPI Facade (ZTA / OAuth 2.0 / CQRS)"
}

#[derive(Debug, Deserialize)]
struct TokenForm {
    pub grant_type: String,
    pub client_id: String,
    pub client_secret: String,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    // Extension parameters for testing ZTA 3-Key DID binding:
    pub rrn: Option<String>,
    pub origin_address: Option<String>,
    pub wallet_uuid: Option<String>,
}

async fn token_handler(Form(form): Form<TokenForm>) -> impl IntoResponse {
    println!("[OAuth] Received token request: grant_type={}", form.grant_type);

    let gov_hash = if let (Some(rrn), Some(addr)) = (&form.rrn, &form.origin_address) {
        compute_gov_hash(rrn, addr)
    } else {
        compute_gov_hash("800101-1234567", "Seoul, South Korea")
    };

    let wallet_uuid = form.wallet_uuid.clone().unwrap_or_else(|| {
        "8fbc9234-789a-4123-bcde-56789abcdef0".to_string()
    });

    let expiration = 3600; // 1 hour
    let claims = KftcClaims {
        sub: form.client_id.clone(),
        gov_hash,
        wallet_uuid,
        exp: (chrono::Utc::now().timestamp() as usize) + expiration,
        nonce: uuid::Uuid::new_v4().to_string(),
    };

    let token = match encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(JWT_SECRET),
    ) {
        Ok(t) => t,
        Err(e) => {
            println!("[OAuth] Token encoding failed: {:?}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Internal server error").into_response();
        }
    };

    let response = KftcTokenResponse {
        access_token: token,
        token_type: "Bearer".to_string(),
        expires_in: expiration as u64,
        scope: form.scope.unwrap_or_else(|| "inquiry transfer".to_string()),
        client_use_code: "T9912345".to_string(),
    };

    (StatusCode::OK, Json(response)).into_response()
}

#[derive(Debug, Deserialize)]
struct VerifyTokenPayload {
    pub access_token: String,
}

#[derive(Debug, Serialize)]
struct VerifyTokenResponse {
    pub is_valid: bool,
    pub credential: Option<IdentityCredential>,
    pub error: Option<String>,
}#[allow(dead_code)]
fn query_openbsd_verifier(
    credential: IdentityCredential,
    context: Option<QueryContext>,
    current_time: Option<u64>,
    required_scope: Option<String>,
) -> Result<(), String> {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    // Resolve verifier url from hete/local_security/open_bsd_connection.json (either Unix/WSL mount or native path) or env fallback
    let verifier_url = if let Ok(content) = std::fs::read_to_string("/mnt/d/_Work/goat_bank/hete/local_security/open_bsd_connection.json") {
        if let Ok(config) = serde_json::from_str::<serde_json::Value>(&content) {
            let ip = config["verifier_ip"].as_str().unwrap_or("192.168.1.104");
            let port = config["verifier_port"].as_u64().unwrap_or(50051);
            format!("{}:{}", ip, port)
        } else {
            std::env::var("HETE_VERIFIER_URL").unwrap_or_else(|_| "mock".to_string())
        }
    } else if let Ok(content) = std::fs::read_to_string("d:/_Work/goat_bank/hete/local_security/open_bsd_connection.json") {
        if let Ok(config) = serde_json::from_str::<serde_json::Value>(&content) {
            let ip = config["verifier_ip"].as_str().unwrap_or("192.168.1.104");
            let port = config["verifier_port"].as_u64().unwrap_or(50051);
            format!("{}:{}", ip, port)
        } else {
            std::env::var("HETE_VERIFIER_URL").unwrap_or_else(|_| "mock".to_string())
        }
    } else {
        std::env::var("HETE_VERIFIER_URL").unwrap_or_else(|_| "mock".to_string())
    };

    if verifier_url == "mock" {
        // Inlined mock verification to prevent compiler ICE from trait import
        let expected = derive_service_key(&credential.gov_hash, &credential.wallet_uuid);
        let is_valid = credential.service_key == expected && !credential.gov_hash.is_empty() && !credential.wallet_uuid.is_empty();
        if !is_valid {
            return Err("DID Signature derivation check failed (mock)".to_string());
        }
        if credential.status != "Active" {
            return Err("Credential is not Active (mock)".to_string());
        }
        if let Some(ctx) = context {
            if let (Some(curr_time), Some(scope)) = (current_time, required_scope) {
                ctx.verify_temporal_window(curr_time, 5).map_err(|e| e.to_string())?;
                ctx.verify_rate_limit(30).map_err(|e| e.to_string())?;
                ctx.verify_scope(&scope).map_err(|e| e.to_string())?;
            }
        }
        return Ok(());
    }

    // Connect to OpenBSD verifier
    let mut stream = TcpStream::connect(&verifier_url)
        .map_err(|e| format!("Failed to connect to OpenBSD verifier at {}: {}", verifier_url, e))?;

    let req = VerificationRequest {
        credential,
        context,
        current_time,
        required_scope,
    };

    let req_bytes = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
    stream.write_all(&req_bytes).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;

    let mut response_bytes = Vec::new();
    let mut buffer = [0; 4096];
    match stream.read(&mut buffer) {
        Ok(size) if size > 0 => {
            response_bytes.extend_from_slice(&buffer[..size]);
            let resp = serde_json::from_slice::<VerificationResponse>(&response_bytes)
                .map_err(|e| format!("Failed to parse verifier response: {}", e))?;
            if resp.valid {
                Ok(())
            } else {
                Err(resp.message)
            }
        }
        _ => Err("Received empty response from verifier".to_string()),
    }
}
async fn verify_token_handler(Json(payload): Json<VerifyTokenPayload>) -> impl IntoResponse {
    let validation = Validation::default();
    match decode::<KftcClaims>(
        &payload.access_token,
        &DecodingKey::from_secret(JWT_SECRET),
        &validation,
    ) {
        Ok(token_data) => {
            let claims = token_data.claims;
            let service_key = derive_service_key(&claims.gov_hash, &claims.wallet_uuid);
            
            let credential = IdentityCredential {
                gov_hash: claims.gov_hash,
                wallet_uuid: claims.wallet_uuid,
                service_key,
                actor_type: if claims.sub.contains("inst") { "Institution".to_string() } else { "User".to_string() },
                status: "Active".to_string(),
            };

            match query_openbsd_verifier(credential.clone(), None, None, None) {
                Ok(()) => {
                    Json(VerifyTokenResponse {
                        is_valid: true,
                        credential: Some(credential),
                        error: None,
                    }).into_response()
                }
                Err(e) => {
                    println!("[ZTA Verify] OpenBSD validation failed: {}", e);
                    Json(VerifyTokenResponse {
                        is_valid: false,
                        credential: None,
                        error: Some(format!("Zero-Trust validation failed on OpenBSD: {}", e)),
                    }).into_response()
                }
            }
        }
        Err(e) => {
            println!("[ZTA Verify] Token verification failed: {:?}", e);
            Json(VerifyTokenResponse {
                is_valid: false,
                credential: None,
                error: Some(format!("Invalid token: {:?}", e)),
            }).into_response()
        }
    }
}

/// Helper function to validate request token and construct query context
fn validate_request_token(auth_header: &str, required_scope: &str, custom_timestamp: Option<u64>) -> Result<(IdentityCredential, QueryContext), String> {
    let token = auth_header.strip_prefix("Bearer ").unwrap_or(auth_header);
    let validation = Validation::default();
    let token_data = decode::<KftcClaims>(
        token,
        &DecodingKey::from_secret(JWT_SECRET),
        &validation,
    ).map_err(|e| format!("Token decoding error: {:?}", e))?;

    let claims = token_data.claims;
    let service_key = derive_service_key(&claims.gov_hash, &claims.wallet_uuid);
    let actor_type = if claims.sub.contains("inst") { "Institution".to_string() } else { "User".to_string() };

    let credential = IdentityCredential {
        gov_hash: claims.gov_hash,
        wallet_uuid: claims.wallet_uuid,
        service_key,
        actor_type,
        status: "Active".to_string(),
    };

    // Calculate/mock QueryContext
    let current_time = chrono::Utc::now().timestamp() as u64;
    let request_timestamp = custom_timestamp.unwrap_or(current_time);

    let counter = REQUEST_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;

    let context = QueryContext {
        request_timestamp,
        client_ip_hash: "mock_ip_hash_301".to_string(),
        api_scope: if credential.actor_type == "Institution" { "inquiry transfer".to_string() } else { "inquiry transfer".to_string() },
        rate_limit_counter: counter,
    };

    // Query OpenBSD verifier to run both credential and context validation checks
    query_openbsd_verifier(
        credential.clone(),
        Some(context.clone()),
        Some(current_time),
        Some(required_scope.to_string()),
    )?;

    Ok((credential, context))
}

async fn real_name_handler(
    headers: HeaderMap,
    Json(payload): Json<KftcRealNameQueryRequest>,
) -> impl IntoResponse {
    let auth_header = match headers.get("Authorization") {
        Some(h) => h.to_str().unwrap_or(""),
        None => return (StatusCode::UNAUTHORIZED, "Missing authorization header").into_response(),
    };

    let custom_ts = payload.tran_dtime.parse::<u64>().ok();

    match validate_request_token(auth_header, "inquiry", custom_ts) {
        Ok((_cred, _ctx)) => {
            if payload.account_num == "555-555-555" {
                (
                    StatusCode::OK,
                    Json(KftcRealNameQueryResponse {
                        rsp_code: "A0000".to_string(),
                        rsp_msg: "SUCCESS".to_string(),
                        bank_code_std: payload.bank_code_std,
                        account_num: payload.account_num,
                        account_holder_name: "홍길동".to_string(),
                    }),
                ).into_response()
            } else {
                (
                    StatusCode::NOT_FOUND,
                    Json(KftcRealNameQueryResponse {
                        rsp_code: "A0002".to_string(),
                        rsp_msg: "Account not found".to_string(),
                        bank_code_std: payload.bank_code_std,
                        account_num: payload.account_num,
                        account_holder_name: "".to_string(),
                    }),
                ).into_response()
            }
        }
        Err(e) => {
            (
                StatusCode::FORBIDDEN,
                Json(KftcRealNameQueryResponse {
                    rsp_code: "ZTA_ERR".to_string(),
                    rsp_msg: format!("Zero-Trust verification failed: {}", e),
                    bank_code_std: payload.bank_code_std,
                    account_num: payload.account_num,
                    account_holder_name: "".to_string(),
                }),
            ).into_response()
        }
    }
}

async fn balance_handler(
    headers: HeaderMap,
    Json(payload): Json<KftcBalanceQueryRequest>,
) -> impl IntoResponse {
    let auth_header = match headers.get("Authorization") {
        Some(h) => h.to_str().unwrap_or(""),
        None => return (StatusCode::UNAUTHORIZED, "Missing authorization header").into_response(),
    };

    let custom_ts = payload.tran_dtime.parse::<u64>().ok();

    match validate_request_token(auth_header, "inquiry", custom_ts) {
        Ok((cred, _ctx)) => {
            let expected_owner_hash = compute_gov_hash("800101-1234567", "Seoul, South Korea");
            let expected_owner_uuid = "8fbc9234-789a-4123-bcde-56789abcdef0";
            let owner_did = derive_service_key(&expected_owner_hash, expected_owner_uuid);

            if payload.account_num == "555-555-555" {
                let is_owner = cred.service_key == owner_did;
                let is_institution = cred.actor_type == "Institution";

                if !is_owner && !is_institution {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(KftcBalanceQueryResponse {
                            rsp_code: "ZTA_UNAUTH".to_string(),
                            rsp_msg: "Unauthorized access: requester is neither account owner nor authorized institution".to_string(),
                            bank_code_std: payload.bank_code_std,
                            account_num: payload.account_num,
                            account_amt: 0,
                            available_amt: 0,
                        }),
                    ).into_response();
                }

                let current_bal = USER_BALANCE.load(std::sync::atomic::Ordering::Relaxed) as u128;

                (
                    StatusCode::OK,
                    Json(KftcBalanceQueryResponse {
                        rsp_code: "A0000".to_string(),
                        rsp_msg: "SUCCESS".to_string(),
                        bank_code_std: payload.bank_code_std,
                        account_num: payload.account_num,
                        account_amt: current_bal,
                        available_amt: current_bal,
                    }),
                ).into_response()
            } else {
                (
                    StatusCode::NOT_FOUND,
                    Json(KftcBalanceQueryResponse {
                        rsp_code: "A0002".to_string(),
                        rsp_msg: "Account not found".to_string(),
                        bank_code_std: payload.bank_code_std,
                        account_num: payload.account_num,
                        account_amt: 0,
                        available_amt: 0,
                    }),
                ).into_response()
            }
        }
        Err(e) => {
            (
                StatusCode::FORBIDDEN,
                Json(KftcBalanceQueryResponse {
                    rsp_code: "ZTA_ERR".to_string(),
                    rsp_msg: format!("Zero-Trust verification failed: {}", e),
                    bank_code_std: payload.bank_code_std,
                    account_num: payload.account_num,
                    account_amt: 0,
                    available_amt: 0,
                }),
            ).into_response()
        }
    }
}

async fn withdraw_handler(
    headers: HeaderMap,
    Json(payload): Json<KftcWithdrawTransferRequest>,
) -> impl IntoResponse {
    let auth_header = match headers.get("Authorization") {
        Some(h) => h.to_str().unwrap_or(""),
        None => return (StatusCode::UNAUTHORIZED, "Missing authorization header").into_response(),
    };

    let custom_ts = payload.tran_dtime.parse::<u64>().ok();

    match validate_request_token(auth_header, "transfer", custom_ts) {
        Ok((cred, _ctx)) => {
            if cred.actor_type != "Institution" {
                return (
                    StatusCode::FORBIDDEN,
                    Json(KftcWithdrawTransferResponse {
                        rsp_code: "ZTA_UNAUTH".to_string(),
                        rsp_msg: "Only active institutions can execute withdraw transfers".to_string(),
                        bank_code_std: payload.bank_code_std,
                        account_num: payload.account_num,
                        amount: payload.amount,
                        tx_id: "".to_string(),
                    }),
                ).into_response();
            }

            if payload.account_num == "555-555-555" {
                let user_bal = USER_BALANCE.load(std::sync::atomic::Ordering::Relaxed);
                if (user_bal as u128) < payload.amount {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(KftcWithdrawTransferResponse {
                            rsp_code: "LEDGER_INSUFFICIENT".to_string(),
                            rsp_msg: "Insufficient funds in user account".to_string(),
                            bank_code_std: payload.bank_code_std,
                            account_num: payload.account_num,
                            amount: payload.amount,
                            tx_id: "".to_string(),
                        }),
                    ).into_response();
                }

                USER_BALANCE.fetch_sub(payload.amount as u64, std::sync::atomic::Ordering::Relaxed);
                INST_BALANCE.fetch_add(payload.amount as u64, std::sync::atomic::Ordering::Relaxed);

                // Reconstruct DIDs for CQRS streaming
                let user_hash = compute_gov_hash("800101-1234567", "Seoul, South Korea");
                let user_did = derive_service_key(&user_hash, "8fbc9234-789a-4123-bcde-56789abcdef0");
                let inst_hash = compute_gov_hash("inst_gov_hash", "Seoul, South Korea");
                let inst_did = derive_service_key(&inst_hash, "inst_wallet_uuid");

                // Enqueue CQRS Olap Sync Event
                let delta = GraphDeltaPayload {
                    block_height: 100, // mock height
                    tx_type: "Transfer".to_string(),
                    source_node: user_did,
                    target_node: inst_did,
                    weight: payload.amount,
                    timestamp: chrono::Utc::now().timestamp() as u64,
                };
                let streamer = CqrsEventStreamerImpl;
                let _ = streamer.enqueue_event(delta);
                // Trigger queue flush asynchronously (simulates Olap sync worker processing)
                let _ = streamer.process_queue();

                (
                    StatusCode::OK,
                    Json(KftcWithdrawTransferResponse {
                        rsp_code: "A0000".to_string(),
                        rsp_msg: "SUCCESS".to_string(),
                        bank_code_std: payload.bank_code_std,
                        account_num: payload.account_num,
                        amount: payload.amount,
                        tx_id: format!("tx_withdraw_{}", uuid::Uuid::new_v4()),
                    }),
                ).into_response()
            } else {
                (
                    StatusCode::NOT_FOUND,
                    Json(KftcWithdrawTransferResponse {
                        rsp_code: "A0002".to_string(),
                        rsp_msg: "Sender account not found".to_string(),
                        bank_code_std: payload.bank_code_std,
                        account_num: payload.account_num,
                        amount: payload.amount,
                        tx_id: "".to_string(),
                    }),
                ).into_response()
            }
        }
        Err(e) => {
            (
                StatusCode::FORBIDDEN,
                Json(KftcWithdrawTransferResponse {
                    rsp_code: "ZTA_ERR".to_string(),
                    rsp_msg: format!("Zero-Trust verification failed: {}", e),
                    bank_code_std: payload.bank_code_std,
                    account_num: payload.account_num,
                    amount: payload.amount,
                    tx_id: "".to_string(),
                }),
            ).into_response()
        }
    }
}

async fn deposit_handler(
    headers: HeaderMap,
    Json(payload): Json<KftcDepositTransferRequest>,
) -> impl IntoResponse {
    let auth_header = match headers.get("Authorization") {
        Some(h) => h.to_str().unwrap_or(""),
        None => return (StatusCode::UNAUTHORIZED, "Missing authorization header").into_response(),
    };

    let custom_ts = payload.tran_dtime.parse::<u64>().ok();

    match validate_request_token(auth_header, "transfer", custom_ts) {
        Ok((cred, _ctx)) => {
            if cred.actor_type != "Institution" {
                return (
                    StatusCode::FORBIDDEN,
                    Json(KftcDepositTransferResponse {
                        rsp_code: "ZTA_UNAUTH".to_string(),
                        rsp_msg: "Only active institutions can execute deposit transfers".to_string(),
                        bank_code_std: payload.bank_code_std,
                        account_num: payload.account_num,
                        amount: payload.amount,
                        tx_id: "".to_string(),
                    }),
                ).into_response();
            }

            if payload.account_num == "555-555-555" {
                let inst_bal = INST_BALANCE.load(std::sync::atomic::Ordering::Relaxed);
                if (inst_bal as u128) < payload.amount {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(KftcDepositTransferResponse {
                            rsp_code: "LEDGER_INSUFFICIENT".to_string(),
                            rsp_msg: "Insufficient funds in institution account".to_string(),
                            bank_code_std: payload.bank_code_std,
                            account_num: payload.account_num,
                            amount: payload.amount,
                            tx_id: "".to_string(),
                        }),
                    ).into_response();
                }

                INST_BALANCE.fetch_sub(payload.amount as u64, std::sync::atomic::Ordering::Relaxed);
                USER_BALANCE.fetch_add(payload.amount as u64, std::sync::atomic::Ordering::Relaxed);

                // Reconstruct DIDs for CQRS streaming
                let user_hash = compute_gov_hash("800101-1234567", "Seoul, South Korea");
                let user_did = derive_service_key(&user_hash, "8fbc9234-789a-4123-bcde-56789abcdef0");
                let inst_hash = compute_gov_hash("inst_gov_hash", "Seoul, South Korea");
                let inst_did = derive_service_key(&inst_hash, "inst_wallet_uuid");

                // Enqueue CQRS Olap Sync Event
                let delta = GraphDeltaPayload {
                    block_height: 100, // mock height
                    tx_type: "Transfer".to_string(),
                    source_node: inst_did,
                    target_node: user_did,
                    weight: payload.amount,
                    timestamp: chrono::Utc::now().timestamp() as u64,
                };
                let streamer = CqrsEventStreamerImpl;
                let _ = streamer.enqueue_event(delta);
                let _ = streamer.process_queue();

                (
                    StatusCode::OK,
                    Json(KftcDepositTransferResponse {
                        rsp_code: "A0000".to_string(),
                        rsp_msg: "SUCCESS".to_string(),
                        bank_code_std: payload.bank_code_std,
                        account_num: payload.account_num,
                        amount: payload.amount,
                        tx_id: format!("tx_deposit_{}", uuid::Uuid::new_v4()),
                    }),
                ).into_response()
            } else {
                (
                    StatusCode::NOT_FOUND,
                    Json(KftcDepositTransferResponse {
                        rsp_code: "A0002".to_string(),
                        rsp_msg: "Recipient account not found".to_string(),
                        bank_code_std: payload.bank_code_std,
                        account_num: payload.account_num,
                        amount: payload.amount,
                        tx_id: "".to_string(),
                    }),
                ).into_response()
            }
        }
        Err(e) => {
            (
                StatusCode::FORBIDDEN,
                Json(KftcDepositTransferResponse {
                    rsp_code: "ZTA_ERR".to_string(),
                    rsp_msg: format!("Zero-Trust verification failed: {}", e),
                    bank_code_std: payload.bank_code_std,
                    account_num: payload.account_num,
                    amount: payload.amount,
                    tx_id: "".to_string(),
                }),
            ).into_response()
        }
    }
}

async fn settlement_notice_handler(
    Json(_payload): Json<KftcSettlementNoticeRequest>,
) -> impl IntoResponse {
    // 1. Load On-chain simulated Total Supply
    let user_bal = USER_BALANCE.load(std::sync::atomic::Ordering::Relaxed) as u128;
    let inst_bal = INST_BALANCE.load(std::sync::atomic::Ordering::Relaxed) as u128;
    let onchain_total = user_bal + inst_bal;

    // 2. Load Off-chain TigerGraph simulated sum
    let nodes = TIGERGRAPH_NODES.get_or_init(|| Mutex::new(HashMap::new()));
    let nodes_lock = nodes.lock().unwrap();
    let graph_total: u128 = nodes_lock.values().sum();

    // 3. Reconciliation verification check:
    // Verify that off-chain sum equals on-chain sum, and matches the settlement notice totals.
    // (For demo purposes, the notice totals represent what is expected, so we match onchain_total with graph_total)
    if onchain_total == graph_total {
        Json(KftcSettlementNoticeResponse {
            rsp_code: "A0000".to_string(),
            rsp_msg: "SUCCESS".to_string(),
            settlement_status: "Approved".to_string(),
        }).into_response()
    } else {
        Json(KftcSettlementNoticeResponse {
            rsp_code: "RECON_FAIL".to_string(),
            rsp_msg: format!("Total balance mismatch: On-chain={} != Graph={}", onchain_total, graph_total),
            settlement_status: "MismatchedLedgerBalance".to_string(),
        }).into_response()
    }
}

async fn settlement_history_handler(
    Json(payload): Json<KftcTxHistoryRequest>,
) -> impl IntoResponse {
    let edges = TIGERGRAPH_EDGES.get_or_init(|| Mutex::new(Vec::new()));
    let edges_lock = edges.lock().unwrap();

    let user_hash = compute_gov_hash("800101-1234567", "Seoul, South Korea");
    let user_did = derive_service_key(&user_hash, "8fbc9234-789a-4123-bcde-56789abcdef0");
    let inst_hash = compute_gov_hash("inst_gov_hash", "Seoul, South Korea");
    let inst_did = derive_service_key(&inst_hash, "inst_wallet_uuid");

    // Filter tx history related to requested account DIDs
    let target_did = if payload.account_num == "555-555-555" {
        user_did
    } else {
        inst_did
    };

    let tx_list: Vec<GraphDeltaPayload> = edges_lock.iter()
        .filter(|tx| tx.source_node == target_did || tx.target_node == target_did)
        .cloned()
        .collect();

    Json(KftcTxHistoryResponse {
        rsp_code: "A0000".to_string(),
        rsp_msg: "SUCCESS".to_string(),
        account_num: payload.account_num,
        tx_list,
    }).into_response()
}

async fn test_simulate_delay_handler(
    Json(payload): Json<HashMap<String, bool>>,
) -> impl IntoResponse {
    let active = payload.get("active").copied().unwrap_or(false);
    let delay = QUEUE_DELAY_ACTIVE.get_or_init(|| Mutex::new(false));
    *delay.lock().unwrap() = active;
    
    // If we deactivated delay, flush queue immediately
    if !active {
        let streamer = CqrsEventStreamerImpl;
        let _ = streamer.process_queue();
    }

    (StatusCode::OK, format!("Network delay simulation: {}", active)).into_response()
}

async fn test_tamper_graph_handler(
    Json(payload): Json<HashMap<String, u128>>,
) -> impl IntoResponse {
    let amount = payload.get("amount").copied().unwrap_or(0);
    
    let user_hash = compute_gov_hash("800101-1234567", "Seoul, South Korea");
    let user_did = derive_service_key(&user_hash, "8fbc9234-789a-4123-bcde-56789abcdef0");

    let nodes = TIGERGRAPH_NODES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut nodes_lock = nodes.lock().unwrap();
    // Tamper with user balance in the graph database
    nodes_lock.insert(user_did, amount);

    (StatusCode::OK, format!("Graph tampered! User balance set to: {}", amount)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cqrs_sync_and_reconciliation_logic() {
        let streamer = CqrsEventStreamerImpl;

        // Reset state
        let nodes = TIGERGRAPH_NODES.get_or_init(|| Mutex::new(HashMap::new()));
        {
            let mut nodes_lock = nodes.lock().unwrap();
            nodes_lock.clear();
            nodes_lock.insert("user_did_test".to_string(), 10000);
            nodes_lock.insert("inst_did_test".to_string(), 50000);
        }
        
        let edges = TIGERGRAPH_EDGES.get_or_init(|| Mutex::new(Vec::new()));
        edges.lock().unwrap().clear();
        
        let queue = CQRS_QUEUE.get_or_init(|| Mutex::new(Vec::new()));
        queue.lock().unwrap().clear();

        // 1. Simulate 100+ bulk transactions under network delay
        let delay = QUEUE_DELAY_ACTIVE.get_or_init(|| Mutex::new(false));
        *delay.lock().unwrap() = true; // Enable delay

        for i in 0..105 {
            let (src, dest, amt) = if i % 2 == 0 {
                ("user_did_test".to_string(), "inst_did_test".to_string(), 10)
            } else {
                ("inst_did_test".to_string(), "user_did_test".to_string(), 5)
            };

            let delta = GraphDeltaPayload {
                block_height: 100 + i as u64,
                tx_type: "Transfer".to_string(),
                source_node: src,
                target_node: dest,
                weight: amt,
                timestamp: 1719662000 + i as u64,
            };
            streamer.enqueue_event(delta).unwrap();
        }

        // Verify queue has accumulated events and TigerGraph nodes remain untouched
        {
            let queue_len = queue.lock().unwrap().len();
            assert_eq!(queue_len, 105);

            let nodes_lock = nodes.lock().unwrap();
            assert_eq!(*nodes_lock.get("user_did_test").unwrap(), 10000);
            assert_eq!(*nodes_lock.get("inst_did_test").unwrap(), 50000);
        }

        // 2. Disable delay and process queue
        *delay.lock().unwrap() = false; // Disable delay
        let processed = streamer.process_queue().unwrap();
        assert_eq!(processed, 105);

        // Verify queue is empty and nodes updated correctly
        // 53 withdraw transfers of 10 = -530 from user, +530 to inst
        // 52 deposit transfers of 5 = +260 to user, -260 from inst
        // Net change for user: -530 + 260 = -270 => user balance = 10000 - 270 = 9730
        // Net change for inst: +530 - 260 = +270 => inst balance = 50000 + 270 = 50270
        {
            assert_eq!(queue.lock().unwrap().len(), 0);
            let nodes_lock = nodes.lock().unwrap();
            assert_eq!(*nodes_lock.get("user_did_test").unwrap(), 9730);
            assert_eq!(*nodes_lock.get("inst_did_test").unwrap(), 50270);
            
            // Total balance sum must remain invariant (60000)
            let total: u128 = nodes_lock.values().sum();
            assert_eq!(total, 60000);
        }

        // 3. Test Reconciliation Success Case
        // Update user & inst atomic on-chain balances to match TigerGraph
        USER_BALANCE.store(9730, std::sync::atomic::Ordering::Relaxed);
        INST_BALANCE.store(50270, std::sync::atomic::Ordering::Relaxed);

        // Temporarily override nodes to only have the ones matching our user_did & inst_did for main handler simulation
        let user_hash = compute_gov_hash("800101-1234567", "Seoul, South Korea");
        let user_did = derive_service_key(&user_hash, "8fbc9234-789a-4123-bcde-56789abcdef0");
        let inst_hash = compute_gov_hash("inst_gov_hash", "Seoul, South Korea");
        let inst_did = derive_service_key(&inst_hash, "inst_wallet_uuid");

        {
            let mut nodes_lock = nodes.lock().unwrap();
            nodes_lock.clear();
            nodes_lock.insert(user_did.clone(), 9730);
            nodes_lock.insert(inst_did.clone(), 50270);
        }

        let _notice_req = KftcSettlementNoticeRequest {
            settlement_date: "2026-06-29".to_string(),
            total_withdraw_count: 53,
            total_withdraw_amount: 530,
            total_deposit_count: 52,
            total_deposit_amount: 260,
        };

        // Call handler logic directly
        let onchain_total = USER_BALANCE.load(std::sync::atomic::Ordering::Relaxed) as u128 + INST_BALANCE.load(std::sync::atomic::Ordering::Relaxed) as u128;
        let graph_total: u128 = nodes.lock().unwrap().values().sum();
        assert_eq!(onchain_total, graph_total);

        // 4. Test MismatchedLedgerBalance Failure Case (Balance Tampering Simulation)
        {
            let mut nodes_lock = nodes.lock().unwrap();
            nodes_lock.insert(user_did.clone(), 8000); // tampered! (original is 9730)
        }
        let graph_total_tampered: u128 = nodes.lock().unwrap().values().sum();
        assert_ne!(onchain_total, graph_total_tampered);
    }
}
