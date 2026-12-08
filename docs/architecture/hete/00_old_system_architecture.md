# HETE System Architecture

본 문서는 GoatBank 생태계의 스테이블 코인 백엔드 인프라인 **HETE** 시스템의 핵심 아키텍처 설계와 망 분리(Network Isolation) 전략을 설명합니다.

## 1. Architectural Philosophy

HETE는 금융 트랜잭션 원장(Ledger) 관리와 외부 접근(API)을 철저하게 분리하는 **Microservice 기반 망 분리 설계**를 핵심으로 합니다. 이는 해킹이나 무단 접근으로부터 코어 금융 데이터를 보호하고, DeH-GNN (AML Engine)과의 안전한 비동기 통신을 지원하기 위함입니다.

## 2. Component Layout

```text
HETE System
 ├── hete_public_api (API Gateway / Edge)
 │    ├── Port: 8080 (External)
 │    ├── Protocol: REST / GraphQL
 │    └── Role: Burde 앱(Frontend)의 요청 수신, 사용자 인증, 인가(Auth), 입력값 검증
 │
 └── hete_core (Private Core Engine)
      ├── Port: 50051 (Internal Only)
      ├── Protocol: gRPC
      └── Role: 트랜잭션 서명 검증, 잔고 관리, 원장 업데이트, 스마트 컨트랙트 상호작용
```

## 3. Network Isolation Strategy

HETE 시스템은 `docker-compose`를 통해 논리적 네트워크 망 분리를 강제합니다.

- **`external-net`**: `hete_public_api` 컨테이너만 접근할 수 있는 외부 인터넷 연결망. Burde 앱과 통신합니다.
- **`internal-net`**: 인터넷 아웃바운드/인바운드가 완전히 차단된 내부 전용망. `hete_core`는 오직 이 망에만 속해 있으며 외부로 포트를 노출하지 않습니다. API Gateway만이 이 망을 통해 Core에 접근할 수 있습니다.

## 4. DeH-GNN (AML) Integration
트랜잭션이 발생하여 `hete_core`에서 처리되기 직전 혹은 직후, 관련 트랜잭션의 Subgraph 데이터는 비동기 메시지 큐(또는 내부 gRPC 채널)를 통해 `DeH-GNN` 파이프라인으로 전송됩니다. 
Monte Carlo Dropout을 통과한 불확실성/사기 확률 스코어가 기준치 이상일 경우, `hete_core`는 트랜잭션을 보류 상태(Suspended)로 전환하여 자금 세탁을 방지합니다.
