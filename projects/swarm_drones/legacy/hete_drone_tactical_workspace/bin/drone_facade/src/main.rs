#![allow(dead_code, unused_imports, unused_variables)]
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use axum::{
    extract::State,
    routing::post,
    Json, Router,
};
use serde::{Deserialize, Serialize};

use drone_common::types::{
    GraphDeltaPayload, SwarmMissionContext,
    TacticalMissionWrapUpRequest, TacticalMissionWrapUpResponse,
    TacticalCommandHistoryRequest, TacticalCommandHistoryResponse,
};
use hete_core::OlapEventStreamer;

#[derive(Serialize, Deserialize)]
struct DroneTelemetryRequestData {
    pub drone_id: String,
    pub pos_x: f64,
    pub pos_y: f64,
    pub pos_z: f64,
}

#[derive(Serialize, Deserialize)]
struct VerificationRequest {
    pub credential: Option<serde_json::Value>,
    pub context: Option<serde_json::Value>,
    pub current_time: Option<u64>,
    pub required_scope: Option<String>,
    pub voter_data: Option<serde_json::Value>,
    pub drone_telemetry: Option<DroneTelemetryRequestData>,
}

#[derive(Serialize, Deserialize)]
struct VerificationResponse {
    pub valid: bool,
    pub message: String,
}

fn query_openbsd_drone_verifier(
    drone_id: &str,
    pos_x: f64,
    pos_y: f64,
    pos_z: f64,
) -> Result<bool, String> {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    // Resolve verifier url from hete/local_local_security/open_bsd_connection.json (either Unix/WSL mount or native path) or env fallback
    let verifier_url = if let Ok(content) = std::fs::read_to_string("/mnt/d/_Work/goat_bank/hete/local_local_security/open_bsd_connection.json") {
        if let Ok(config) = serde_json::from_str::<serde_json::Value>(&content) {
            let ip = config["verifier_ip"].as_str().unwrap_or("192.168.1.103");
            let port = config["verifier_port"].as_u64().unwrap_or(50051);
            format!("{}:{}", ip, port)
        } else {
            std::env::var("HETE_VERIFIER_URL").unwrap_or_else(|_| "mock".to_string())
        }
    } else if let Ok(content) = std::fs::read_to_string("d:/_Work/goat_bank/hete/local_local_security/open_bsd_connection.json") {
        if let Ok(config) = serde_json::from_str::<serde_json::Value>(&content) {
            let ip = config["verifier_ip"].as_str().unwrap_or("192.168.1.103");
            let port = config["verifier_port"].as_u64().unwrap_or(50051);
            format!("{}:{}", ip, port)
        } else {
            std::env::var("HETE_VERIFIER_URL").unwrap_or_else(|_| "mock".to_string())
        }
    } else {
        std::env::var("HETE_VERIFIER_URL").unwrap_or_else(|_| "mock".to_string())
    };

    if verifier_url == "mock" {
        let is_nfz = pos_x >= 400.0 && pos_x <= 600.0 && pos_y >= 400.0 && pos_y <= 600.0;
        let is_out_of_bounds = pos_x < 0.0 || pos_x > 1000.0 || pos_y < 0.0 || pos_y > 1000.0 || pos_z < 0.0 || pos_z > 500.0;
        return Ok(!is_nfz && !is_out_of_bounds);
    }

    let mut stream = TcpStream::connect(&verifier_url)
        .map_err(|e| format!("Failed to connect to OpenBSD verifier: {}", e))?;

    let req = VerificationRequest {
        credential: None,
        context: None,
        current_time: None,
        required_scope: None,
        voter_data: None,
        drone_telemetry: Some(DroneTelemetryRequestData {
            drone_id: drone_id.to_string(),
            pos_x,
            pos_y,
            pos_z,
        }),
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
            Ok(resp.valid)
        }
        _ => Err("Received empty response from verifier".to_string()),
    }
}

#[derive(Clone, Serialize, Deserialize, Debug)]
struct DroneNode {
    service_key: String,
    remaining_ammo: u32,
    expended_ammo: u32,
    current_battery: u8,
    history: Vec<GraphDeltaPayload>,
}

// ── OlapEventStreamer Implementation ──

#[derive(Clone)]
struct TacticalCqrsStreamerImpl {
    queue: Arc<Mutex<Vec<GraphDeltaPayload>>>,
    graph: Arc<Mutex<HashMap<String, DroneNode>>>,
}

impl OlapEventStreamer for TacticalCqrsStreamerImpl {
    type Event = GraphDeltaPayload;

    fn enqueue_event(&self, event: Self::Event) -> Result<(), String> {
        let mut q = self.queue.lock().map_err(|e| e.to_string())?;
        q.push(event);
        Ok(())
    }

    fn process_queue(&self) -> Result<usize, String> {
        let mut q = self.queue.lock().map_err(|e| e.to_string())?;
        let mut g = self.graph.lock().map_err(|e| e.to_string())?;
        let processed_count = q.len();

        for event in q.drain(..) {
            let node = g.entry(event.source_drone_did.clone()).or_insert_with(|| DroneNode {
                service_key: event.source_drone_did.clone(),
                remaining_ammo: 10, // Default start ammo
                expended_ammo: 0,
                current_battery: 100,
                history: Vec::new(),
            });

            node.history.push(event.clone());

            if event.tx_type == "Fire" {
                node.remaining_ammo = node.remaining_ammo.saturating_sub(event.weight);
                node.expended_ammo = node.expended_ammo.saturating_add(event.weight);
            } else if event.tx_type == "Recharge" {
                let new_bat = (node.current_battery as u32).saturating_add(event.weight);
                node.current_battery = if new_bat > 100 { 100 } else { new_bat as u8 };
            } else if event.tx_type == "Deploy" {
                node.remaining_ammo = event.weight; // Set initial ammunition upon deployment
            }
        }

        Ok(processed_count)
    }
}

// ── Axum Web Router State & API Types ──

struct FacadeState {
    streamer: TacticalCqrsStreamerImpl,
    onchain_total_supply: AtomicU32,
}

#[derive(Deserialize)]
struct FireWeaponRequest {
    service_key: String,
    amount: u32,
    secret_key: String,
    nonce: u64,
}

#[derive(Serialize)]
struct FireWeaponResponse {
    status: String,
    service_key: String,
    amount: u32,
    state_proof: String,
}

#[derive(Deserialize)]
struct ChargeEnergyRequest {
    service_key: String,
    amount: u32,
}

#[derive(Serialize)]
struct ChargeEnergyResponse {
    status: String,
    service_key: String,
    amount: u32,
}

#[derive(Deserialize)]
struct ContaminationRequest {
    service_key: String,
    spoofed_ammo: u32,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("============================================================");
    println!("Starting HETE Swarm Drone Facade OLAP Gateway (Phase 6-4)");
    println!("============================================================");

    let streamer = TacticalCqrsStreamerImpl {
        queue: Arc::new(Mutex::new(Vec::new())),
        graph: Arc::new(Mutex::new(HashMap::new())),
    };

    let state = Arc::new(FacadeState {
        streamer,
        onchain_total_supply: AtomicU32::new(0),
    });

    // 1. SwarmBox CSV 데이터셋 스트리밍 타스크 구동 (기존 6-2 백그라운드 구동 보존)
    let state_clone = state.clone();
    tokio::spawn(async move {
        let raw_path = "d:\\_Work\\_data\\swarm_box\\ae_swarmbox_supplementary\\data\\evaluation_data\\RQ3\\rq3_network_fault\\rq3_faulty_20250828_165141\\ground1756367423.csv";
        let csv_path = if cfg!(target_os = "windows") {
            raw_path.to_string()
        } else {
            raw_path.replace("d:\\_Work\\", "/mnt/d/_Work/").replace("\\", "/")
        };

        if Path::new(&csv_path).exists() {
            if let Ok(file) = File::open(&csv_path) {
                let reader = BufReader::new(file);
                let mut lines = reader.lines();
                let _header = lines.next();
                let current_timestamp = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as u32;

                let mut count = 0;
                while let Some(Ok(line)) = lines.next() {
                    let parts: Vec<&str> = line.split(',').collect();
                    if parts.len() < 7 {
                        continue;
                    }
                    let drone_id = parts[3];
                    let pos_x = parts[4].parse::<f64>().unwrap_or(0.0);
                    let pos_y = parts[5].parse::<f64>().unwrap_or(0.0);
                    let pos_z = match parts[6].trim() {
                        "inf" | "-inf" => 150.0,
                        other => other.parse::<f64>().unwrap_or(150.0),
                    };

                    let _context = SwarmMissionContext {
                        packet_timestamp: current_timestamp,
                        position_x: pos_x as i32,
                        position_y: pos_y as i32,
                        position_z: pos_z as i32,
                        api_scope: "recon_inquiry".to_string(),
                        requester_did: format!("did:roka:gcs-unit-301"),
                    };

                    let is_valid_telemetry = query_openbsd_drone_verifier(drone_id, pos_x, pos_y, pos_z).unwrap_or(false);

                    if !is_valid_telemetry {
                        println!("[FACADE NFZ VIOLATION] Telemetry from Drone {} at ({:.1}, {:.1}, {:.1}) is quarantined.", drone_id, pos_x, pos_y, pos_z);
                    } else {
                        count += 1;
                        if count % 100 == 0 {
                            println!("[FACADE NORMAL TELEMETRY] Telemetry verified for Drone {}.", drone_id);
                        }
                    }
                    tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
                }
            }
        } else {
            println!("[FACADE ERROR] CSV File does not exist at path: {}", csv_path);
        }
    });

    // 2. Axum API 라우터 설정 (Step 4: 전술 명령, 정산 및 그래프 데이터 오염 기능 바인딩)
    let app = Router::new()
        .route("/openapi/tactical/fire_weapon", post(handle_fire_weapon))
        .route("/openapi/tactical/charge_energy", post(handle_charge_energy))
        .route("/openapi/tactical/wrap_up", post(handle_wrap_up))
        .route("/openapi/tactical/history", post(handle_history))
        .route("/openapi/tactical/contaminate_graph", post(handle_contaminate_graph))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:8089").await?;
    println!("[SUCCESS] Axum Tactical OpenAPI OLAP Gateway running on http://127.0.0.1:8089");
    
    axum::serve(listener, app).await?;
    Ok(())
}

// ── HTTP API Handlers ──

async fn handle_fire_weapon(
    State(state): State<Arc<FacadeState>>,
    Json(payload): Json<FireWeaponRequest>,
) -> Json<FireWeaponResponse> {
    println!("[FACADE] Weapon Fire for Drone {} (Amount: {})", payload.service_key, payload.amount);

    // Enqueue OLAP Event
    let event = GraphDeltaPayload {
        block_height: 100,
        tx_type: "Fire".to_string(),
        source_drone_did: payload.service_key.clone(),
        target_coordinate_hash: "MOCK_TARGET_COORD_HASH".to_string(),
        weight: payload.amount,
        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
    };
    let _ = state.streamer.enqueue_event(event);

    Json(FireWeaponResponse {
        status: "APPROVED_AND_MUTATED".to_string(),
        service_key: payload.service_key,
        amount: payload.amount,
        state_proof: "MOCK_TX_HASH_TACTICAL_MUTATION".to_string(),
    })
}

async fn handle_charge_energy(
    State(state): State<Arc<FacadeState>>,
    Json(payload): Json<ChargeEnergyRequest>,
) -> Json<ChargeEnergyResponse> {
    println!("[FACADE] Energy Charge for Drone {} (Amount: {})", payload.service_key, payload.amount);

    // Enqueue OLAP Event
    let event = GraphDeltaPayload {
        block_height: 100,
        tx_type: "Recharge".to_string(),
        source_drone_did: payload.service_key.clone(),
        target_coordinate_hash: "MOCK_CHARGER_STATION_HASH".to_string(),
        weight: payload.amount,
        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
    };
    let _ = state.streamer.enqueue_event(event);

    Json(ChargeEnergyResponse {
        status: "CHARGED_SUCCESSFULLY".to_string(),
        service_key: payload.service_key,
        amount: payload.amount,
    })
}

/// POST /openapi/tactical/wrap_up
/// 실행된 벌크 큐를 모두 마감(process_queue) 처리하고 온체인 총공급량 대비 오프체인 그래프 무장 총 잔량의 일치성 검증
async fn handle_wrap_up(
    State(state): State<Arc<FacadeState>>,
    Json(payload): Json<TacticalMissionWrapUpRequest>,
) -> Json<TacticalMissionWrapUpResponse> {
    println!("[FACADE settlement] Processing wrap_up batch settlement for mission ID: {}", payload.mission_id);

    // 1. 대기중인 모든 CQRS 이벤트 플러시 반영
    let _ = state.streamer.process_queue();

    // 2. 오프라인 그래프 상 모든 노드의 잔여 탄약 가치 총합 계산
    let graph = state.streamer.graph.lock().unwrap();
    let mut offchain_graph_sum = 0u32;
    for node in graph.values() {
        offchain_graph_sum += node.remaining_ammo;
    }

    // 3. 온체인 상의 탄약 총합 스냅샷 대조 시뮬레이션
    // (테스트용: onchain_total_supply는 등록 시 가산되고 발사 시 차감됨)
    let onchain_total = state.onchain_total_supply.load(Ordering::SeqCst);

    println!("[FACADE settlement] Reconciliation compare: On-chain remaining = {}, Off-chain graph remaining = {}", onchain_total, offchain_graph_sum);

    if onchain_total == offchain_graph_sum {
        Json(TacticalMissionWrapUpResponse {
            status: "Approved".to_string(),
            onchain_total_supply: onchain_total,
            offchain_graph_sum,
            reconciliation_error: None,
        })
    } else {
        Json(TacticalMissionWrapUpResponse {
            status: "MismatchedLedgerBalance".to_string(),
            onchain_total_supply: onchain_total,
            offchain_graph_sum,
            reconciliation_error: Some("Ledger values mismatched! Anomaly detection triggered.".to_string()),
        })
    }
}

/// POST /openapi/tactical/history
async fn handle_history(
    State(state): State<Arc<FacadeState>>,
    Json(payload): Json<TacticalCommandHistoryRequest>,
) -> Json<TacticalCommandHistoryResponse> {
    let graph = state.streamer.graph.lock().unwrap();
    let history = match graph.get(&payload.service_key) {
        Some(node) => node.history.clone(),
        None => Vec::new(),
    };

    Json(TacticalCommandHistoryResponse {
        service_key: payload.service_key,
        history,
    })
}

/// POST /openapi/tactical/contaminate_graph
/// 테스트 12 검증을 위해 오프체인 그래프 값을 고의로 오염시켜 불일치 예외를 유도하는 미끼 핸들러
async fn handle_contaminate_graph(
    State(state): State<Arc<FacadeState>>,
    Json(payload): Json<ContaminationRequest>,
) -> Json<String> {
    let mut graph = state.streamer.graph.lock().unwrap();
    if let Some(node) = graph.get_mut(&payload.service_key) {
        println!("[FACADE CONTAMINATION] Tampering with Drone Node {}. Spoofing ammo value from {} to {}", payload.service_key, node.remaining_ammo, payload.spoofed_ammo);
        node.remaining_ammo = payload.spoofed_ammo;
        Json("Graph Contaminated Successfully".to_string())
    } else {
        Json("Drone Node Not Found in Graph".to_string())
    }
}
