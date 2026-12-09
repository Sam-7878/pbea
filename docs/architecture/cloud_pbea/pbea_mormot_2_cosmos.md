# PBEA × mORMot 2 단방향 Cosmos 미러링·분석 모듈 설계 명세서

**Version**: 1.0.0 (Pilot Evaluation Architecture)  
**Date**: 2026-12-09  
**Module Name**: `pbea_cosmos_mirror` (Synopse mORMot 2 / Free Pascal)  
**Target Projects**: `open_banking`, `swarm_drones`, `cloud_pbea`

---

## 1. 목적 및 아키텍처 경계 (Design Principles & Guardrails)

본 모듈은 **Cosmos SDK / CosmWasm**(핵심 인증·정책 선언·계약 원본)과 **Rust PBEA Execution Layer**(4자 정책 결합·OS 커널 격리)의 바깥에서 동작하는 **독립적인 단방향 읽기 전용(One-Way Read-Only) 백업·시계열·분석 메타데이터 엔진**입니다.

### 1.1 핵심 보안 가드레일 (Non-TCB 원칙)
1. **엄격한 단방향 읽기(Strict One-Way Read-Only)**:
   - `pbea_cosmos_mirror`는 Cosmos 노드에 **트랜잭션 서명(Write)을 절대 수행하지 않습니다.** (Protobuf 직렬화, `secp256k1` 키 관리, 가스 추정을 완전히 배제)
   - 온체인 쓰기(정책 선언 $h_P$ 갱신, 3-Key DID 등록/격리, 배치 정산 커밋, 증거 Merkle Root 앵커링)는 별도의 **Rust Control-Plane / Thin Relayer** 또는 Cosmos CLI가 전담합니다.
2. **보안 인가 판단의 역참조 금지**:
   - Rust PBEA Worker 및 Supervisor는 인가(`authorize`), 4자 결합($h_q = h_{P_I} = h_{P_R} = h_e$), 자가 복구(`P-heal-nb`) 판단 시 본 mORMot 2 DB를 참조하지 않습니다.
   - 본 모듈은 오직 **백업, CQRS Read-Model, 시계열 텔레메트리 버퍼링, 이상 징후 분석 메타데이터, O2 포렌식 및 실험 메트릭 집계** 용도로만 사용됩니다.
3. **시점·정책 태깅 불변식**:
   - 미러링되는 모든 백업·분석 레코드에는 반드시 `(block_height, policy_digest)`를 함께 기록하여, 정상적인 동기화 지연(Eventual Consistency)과 실제 원장 불일치·정책 Drift를 명확히 구분합니다.

### 1.2 전체 데이터 흐름도

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ [Layer 1: Trust Anchor] Cosmos SDK + CosmWasm (원본: DID, h_P, 계약, 앵커) │
└──────────────────┬───────────────────────────────────▲──────────────────┘
                   │ (1) LCD REST (Catch-up / Query)   │ (Write Only:
                   │ (2) CometBFT WS (Live Events)     │  Rust Relayer / CLI)
                   ▼ [One-Way Read-Only]               │
┌──────────────────────────────────────────┐   ┌───────┴──────────────────┐
│ [Layer 3: Extension / Backup / Analytics]│   │ [Layer 2: Strict TCB]    │
│  mORMot 2: pbea_cosmos_mirror            │   │  Rust PBEA Workers       │
│  ├─ ICosmosReadClient (HTTP / WS)        │   │  (4-Way Binding + OS     │
│  ├─ TRingBufferBatcher (TSDB/Batch)      │   │   Confinement + P-heal)  │
│  ├─ SQLite3 WAL (Core + Domain Tables)   │◄──┤  (Optional: Audit/Metric │
│  └─ IAnalyticsQueryService (REST/JSON)   │   │   Read-Only Stream Push) │
└──────────────────────────────────────────┘   └──────────────────────────┘
```

---

## 2. REST / WebSocket 구독 규격 (Cosmos Read Protocol)

`pbea_cosmos_mirror`는 Cosmos 노드의 표준 JSON 인터페이스만 소비합니다.

### 2.1 초기 동기화 및 보정 (Cosmos LCD REST API — HTTP/1.1 Keep-Alive)
기동 시 또는 WebSocket 재연결 후 누락된 블록(Gap)을 메우기 위해 아래 엔드포인트를 호출합니다.

| 용도 | HTTP Method & Endpoint | mORMot 2 처리 방식 |
|---|---|---|
| **최신 블록 높이 조회** | `GET /cosmos/base/tendermint/v1beta1/blocks/latest` | 로컬 `sync_checkpoint.last_height`와 비교해 Gap 산출 |
| **특정 높이 블록/Tx 조회** | `GET /cosmos/tx/v1beta1/txs?events=tx.height={H}` | 누락 높이 `last_height + 1 ..= latest` 순차 Catch-up |
| **CosmWasm 스마트 쿼리** | `GET /cosmwasm/wasm/v1/contract/{addr}/smart/{base64_query}` | `GetPolicyDeclaration`, `GetActorDid`, `GetLedgerSupply` 스냅샷 대조 |

### 2.2 실시간 이벤트 구독 (CometBFT WebSocket — `ws://{host}:26657/websocket`)
JSON-RPC 2.0 over WebSocket으로 신규 블록과 CosmWasm 실행 이벤트를 실시간 구독합니다.

```json
{
  "jsonrpc": "2.0",
  "method": "subscribe",
  "id": "pbea-mirror-sub-1",
  "params": {
    "query": "tm.event='Tx' AND wasm._contract_address EXISTS"
  }
}
```

- **보조 구독 (`NewBlockHeader`)**: `tm.event='NewBlockHeader'`를 함께 구독하여 트랜잭션이 없는 빈 블록에서도 `block_height`와 `block_time_ns`의 연속성을 추적합니다.
- **표준 CosmWasm 이벤트 속성 규약**: 3개 프로젝트의 CosmWasm 컨트랙트는 이벤트 발행 시 아래 공통 키를 포함합니다.
  - `pbea_domain`: `"open_banking" | "swarm_drones" | "cloud_pbea"`
  - `pbea_event_type`: `"policy_declared" | "did_updated" | "asset_settled" | "evidence_anchored"`
  - `policy_digest`: `"sha256:..."`

---

## 3. 공통 SQLite3 WAL 및 도메인 메타데이터 스키마

mORMot 2의 내장 SQLite3 엔진을 **WAL 모드(`PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;`)**로 구성하고, **공통 코어 테이블 4종**과 **도메인별 확장 테이블**로 분리합니다.

### 3.1 공통 코어 테이블 (3개 프로젝트 공용)

```sql
-- 1. 동기화 체크포인트 (재기동 및 Gap 복구 기준)
CREATE TABLE sync_checkpoint (
    chain_id          TEXT PRIMARY KEY,
    last_height       INTEGER NOT NULL,
    last_block_hash   TEXT NOT NULL,
    updated_at_ns     INTEGER NOT NULL
);

-- 2. 온체인 정책 선언 미러 (Control-Plane 선언 이력 백업)
CREATE TABLE mirror_policy_declarations (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    domain            TEXT NOT NULL,          -- open_banking | swarm_drones | cloud_pbea
    protocol_id       TEXT NOT NULL,          -- 예: hete.open_banking.transfer_executor
    policy_digest     TEXT NOT NULL,          -- sha256:...
    plan_id           TEXT,                   -- P-plan 커널 계획 해시
    block_height      INTEGER NOT NULL,
    tx_hash           TEXT NOT NULL,
    declared_at_ns    INTEGER NOT NULL,
    raw_json          TEXT NOT NULL,
    UNIQUE(chain_id_height_key, protocol_id, block_height)
);

-- 3. 3-Key DID 신원 및 격리 상태 미러
CREATE TABLE mirror_actor_dids (
    service_key       TEXT PRIMARY KEY,       -- Key 3 (SHA-256)
    domain            TEXT NOT NULL,
    actor_type        TEXT NOT NULL,          -- User | Institution | Drone | CloudNode
    status            TEXT NOT NULL,          -- Active | Suspended | Revoked
    policy_digest     TEXT NOT NULL,
    block_height      INTEGER NOT NULL,
    updated_at_ns     INTEGER NOT NULL
);

-- 4. 외부 증거 체인 앵커 미러 (NIST AU-9 Tail Truncation 검증용)
CREATE TABLE mirror_evidence_anchors (
    anchor_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    domain            TEXT NOT NULL,
    worker_or_node_id TEXT NOT NULL,
    seq_start         INTEGER NOT NULL,
    seq_end           INTEGER NOT NULL,
    merkle_root       TEXT NOT NULL,
    last_hmac         TEXT NOT NULL,
    policy_digest     TEXT NOT NULL,
    block_height      INTEGER NOT NULL,
    tx_hash           TEXT NOT NULL
);
```

### 3.2 도메인별 확장 메타데이터 테이블

#### A. `open_banking` (CQRS OLAP 미러 & 정산 대사)
```sql
CREATE TABLE ob_tx_metadata (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    tx_id             TEXT UNIQUE NOT NULL,
    operation         TEXT NOT NULL,          -- withdraw_transfer, burn_stablecoin 등
    from_account      TEXT,
    to_account        TEXT,
    amount            INTEGER NOT NULL,
    policy_digest     TEXT NOT NULL,
    block_height      INTEGER NOT NULL,       -- 0이면 오프체인 큐 버퍼링 상태
    reconciled        INTEGER NOT NULL DEFAULT 0,
    created_at_ns     INTEGER NOT NULL
);
```

#### B. `swarm_drones` (고속 정수 타임스탬프 TSDB 파이프라인 & 토폴로지 메타데이터)
```sql
CREATE TABLE sd_telemetry_ts (
    ts_ns             INTEGER NOT NULL,       -- 정수형 나노초 타임스탬프 (고속 인덱싱)
    drone_service_key TEXT NOT NULL,
    pos_x             INTEGER NOT NULL,       -- CosmWasm 결정론 호환 정수 좌표 (i32)
    pos_y             INTEGER NOT NULL,
    pos_z             INTEGER NOT NULL,
    battery_pct       INTEGER NOT NULL,
    remaining_ammo    INTEGER NOT NULL,
    policy_digest     TEXT NOT NULL,
    block_height      INTEGER NOT NULL,
    PRIMARY KEY (drone_service_key, ts_ns)
) WITHOUT ROWID;
```

#### C. `cloud_pbea` (다중 홉 포렌식 & 실험 메트릭 집계)
```sql
CREATE TABLE cp_forensics_events (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id       TEXT NOT NULL,
    scenario_id       TEXT NOT NULL,          -- D1..D7, O1..O4, H1, Agent 등
    node_id           TEXT NOT NULL,
    hop_index         INTEGER NOT NULL,
    outcome           TEXT NOT NULL,          -- Commit | Reject | Quarantine
    disagreeing_plane TEXT,                   -- runtime | evidence | transition | null
    policy_digest     TEXT NOT NULL,
    block_height      INTEGER NOT NULL,
    latency_us        INTEGER NOT NULL,
    ts_ns             INTEGER NOT NULL
);
```

---

## 4. 동기화 정합성 및 고속 배치 규칙 (Sync & Batch Pipeline)

1. **Gap 탐지 및 자동 보정 (Catch-up First, Live Second)**:
   - WebSocket으로 수신한 이벤트의 `block_height`가 `sync_checkpoint.last_height + 1`보다 크면, 실시간 이벤트를 인메모리 큐에 잠시 보류하고 LCD REST API로 누락 구간을 먼저 적재한 뒤 큐를 플러시합니다.
2. **멱등성(Idempotency) 보장**:
   - 모든 미러 테이블은 `(tx_hash, event_index)` 또는 `(service_key, ts_ns)` 기반 `INSERT OR REPLACE / ON CONFLICT DO UPDATE`를 사용하여 재연결이나 중복 수신 시에도 데이터 중복을 방지합니다.
3. **고속 시계열 배치 적재 (`TRingBufferBatcher`)**:
   - `swarm_drones`의 초당 수천 건 MAVLink 텔레메트리나 `cloud_pbea`의 대량 실험 로그는 건별 `INSERT` 대신 mORMot 2의 `TSynLockFreeQueue`/링 버퍼에 모았다가 **500건 또는 200 ms 주기**로 단일 SQLite 트랜잭션(`BEGIN ... COMMIT`)에 일괄 적재합니다.
4. **지연 vs. 변조 구분 (Reconciliation Rule)**:
   - 정산 대사(`settlement_reconcile` / `wrap_up`) 시 mORMot 2의 집계 합계와 Cosmos 온체인 합계가 다를 경우, 먼저 `sync_checkpoint.last_height >= target_block_height`인지 확인합니다.
   - 동기화가 완료된 높이에서도 합계가 어긋나면 이를 **오프체인 백업/그래프 오염(`MismatchedLedgerBalance`)**으로 판정하고 경보를 기록합니다.

---

## 5. 향후 엔터프라이즈 교체를 위한 추상 인터페이스 (Clean Swappability)

파일럿 평가가 끝나고 상용화할 때 mORMot 2 모듈을 전문 엔터프라이즈 서버군으로 무통 교체할 수 있도록, 모듈 내부를 아래 3개의 **mORMot 2 SOA 인터페이스(`IInvokable`)**로 캡슐화합니다.

```pascal
type
  /// 1. 이벤트 수집 어댑터 (파일럿: Cosmos WS/REST -> 상용: Kafka / Debezium / gRPC Stream)
  ICosmosMirrorSource = interface(IInvokable)
    ['{A1B2C3D4-1111-4000-8000-000000000001}']
    function GetLatestBlockHeight: Int64;
    function FetchBlockEvents(FromHeight, ToHeight: Int64; out EventsJson: RawUtf8): Boolean;
  end;

  /// 2. 도메인별 저장소 어댑터 (파일럿: SQLite3 WAL -> 상용: PostgreSQL / TimescaleDB / ClickHouse)
  IMetadataBatchSink = interface(IInvokable)
    ['{A1B2C3D4-2222-4000-8000-000000000002}']
    function FlushBatch(const Domain: RawUtf8; const RecordsJson: RawUtf8;
      BlockHeight: Int64): Integer;
    function VerifyReconciliation(const Domain: RawUtf8; TargetHeight: Int64;
      ExpectedTotal: Int64; out ObservedTotal: Int64): Boolean;
  end;

  /// 3. 외부 조회/포렌식 API (파일럿: mORMot 2 HTTP -> 상용: GraphQL / OpenTelemetry / SIEM)
  IPbeaAnalyticsQuery = interface(IInvokable)
    ['{A1B2C3D4-3333-4000-8000-000000000003}']
    function QueryO2Forensics(const CampaignId: RawUtf8): RawUtf8;
    function QueryTelemetryWindow(const DroneKey: RawUtf8; FromNs, ToNs: Int64): RawUtf8;
    function QueryLedgerBalanceSummary(TargetHeight: Int64): RawUtf8;
  end;
```

### 파일럿 vs. 상용화 컴포넌트 1:1 교체 매핑

| 인터페이스 | 파일럿 구현 (`pbea_cosmos_mirror`) | 향후 상용화 교체 대상 | Rust PBEA / Cosmos 수정 여부 |
|---|---|---|---|
| `ICosmosMirrorSource` | mORMot 2 HTTP/WS 클라이언트 | Kafka + Cosmos State Streaming Indexer | **수정 없음 (0 LoC)** |
| `IMetadataBatchSink` | SQLite3 WAL + 인메모리 링 버퍼 | PostgreSQL(OLTP) + TimescaleDB(TSDB) + TigerGraph(OLAP) | **수정 없음 (0 LoC)** |
| `IPbeaAnalyticsQuery` | mORMot 2 경량 REST/JSON 서버 | OpenTelemetry + Grafana / SIEM 대시보드 | **수정 없음 (0 LoC)** |

---

## 6. 추천 디렉터리 구조 (`pbea` 저장소 내 배치)

```text
pbea/
├── crates/                         # [Rust TCB] poa-core, poa-protocol, poa-sandbox
├── extensions/
│   └── mormot2_cosmos_mirror/      # [공통 mORMot 2 단방향 미러·분석 모듈]
│       ├── src/
│       │   ├── PbeaMirror.Interfaces.pas   # ICosmosMirrorSource, IMetadataBatchSink 등
│       │   ├── PbeaMirror.CosmosClient.pas # LCD REST Catch-up & CometBFT WS 구독
│       │   ├── PbeaMirror.Batcher.pas      # 고속 정수 타임스탬프 링 버퍼 배치 적재
│       │   ├── PbeaMirror.Schema.pas       # 공통 + 3대 도메인 SQLite3 WAL 스키마
│       │   └── PbeaMirror.Server.pas       # 독립 실행형 Read-Only 분석 REST 데몬
│       └── config/
│           ├── open_banking.mirror.json
│           ├── swarm_drones.mirror.json
│           └── cloud_pbea.mirror.json
└── projects/
    ├── open_banking/
    ├── swarm_drones/
    └── cloud_pbea/
```