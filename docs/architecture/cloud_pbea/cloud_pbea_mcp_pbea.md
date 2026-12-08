# 후속 연구 기획서: Cloud-PBEA 및 MCP-PBEA
**분산 클라우드 및 다중 홉 LLM Agent 환경을 위한 증명 기반 정책 결합 실행 아키텍처**  
*(Attested Policy-Bound Execution for Cloud-Native Services and Multi-Hop LLM Agents)*

---

## 1. 연구 배경 및 기존 PBEA(Paper 1)와의 연결성

기존 PBEA 연구(Paper 1)는 단일 호스트 프로세스 실행 계층에서 업무 규칙(전이 평면), OS 커널 격리(런타임 평면), 감사 로그(증거 평면)를 **4자 정책 Identity 일치(`Bound(q)`)**로 결합하여 설정 이탈(Drift)과 LLM Confused Deputy의 실제 피해 효과를 0건으로 차단함을 입증했다.

그러나 현대 엔터프라이즈 및 AI 서비스는 단일 머신을 넘어 **Kubernetes 기반 클라우드 클러스터**와 **외부 상용 LLM API + 원격 MCP(Model Context Protocol) 툴 서버**로 구성된 다중 홉(Multi-Hop) 환경에서 동작한다. 본 후속 연구는 Paper 1이 Section 9.7 및 Table 14(NIST SP 800-53 Gap)에서 명시적으로 남긴 구조적 공백을 정면으로 해결하는 연작 연구로 설계한다.

### Paper 1의 공백(Gap)과 Paper 2의 4대 핵심 연구 축 매핑

| Paper 1의 한계 및 공백 (Ref. Table 14 & Sec. 9.7) | Paper 2의 해결 과제 (4대 핵심 연구 축) |
| :--- | :--- |
| **TCB 신뢰 가정 & `C1`(Mapper 결함) 미탐지**, `SI-7` 소프트웨어 무결성 부재 | **축 ① 원격 증명 결합 (Attested Binding)**: TEE(TDX/SEV-SNP/Nitro) 및 SPIFFE/SPIRE 기반 원격 증명으로 원격 노드·Mapper의 무결성과 커널 규칙 적용 사실을 암호학적으로 결속 (`C1` 차단) |
| **단일 호스트 프로세스 격리**, WSL 2 제약으로 인한 `K5`(Tetragon/Falco) `by construction` 평가, `O4` 경계 조건 | **축 ② 클라우드 네이티브 다계층 결합 및 분산 치유**: Kubernetes + Envoy(L7) + eBPF LSM(Tetragon/Cilium) 다계층 `P-plan` 결합, Rolling Update용 `Distributed P-heal-nb`, 실제 오픈소스 스택과 정면 비교 |
| **외부 LLM API(커널 제어 불가)**, `AC-4`(정보 흐름 제어) 부재로 인한 **정책 허용 내 유도 행동** 미차단 | **축 ③ MCP 다중 홉 정책 결합 및 Taint-Aware 전이 평면**: 비신뢰 추론기(LLM)와 정책 결합 도구 평면 분리, Hop-by-Hop 서명 토큰 기반 권한 단조 축소(Attenuation), Taint 기반 정보 흐름 불변식 도입 |
| **단일 메모리 스냅샷(`D*`)**, 로컬 감사 로그(`AU-9` 외부 앵커 의존성), 단일 서비스 평가 | **축 ④ 분산 상태·외부 부수효과 일관성 및 실전 벤치마크**: Policy-Bound Outbox/DB Proxy, 외부 증인(Transparency Log) 기반 분산 증거 체인, AgentDojo/InjecAgent 기반 다중 홉 실증 |

---

## 2. 연구 질문 (RQ1–RQ5) 및 목표 기여 (C1–C5)

### 연구 질문 (Research Questions)
* **RQ1 (원격 증명과 `C1` 해소)**: 원격 노드와 Mapper를 신뢰할 수 없는 클라우드·MCP 환경에서, 증명 기반 정책 결합(Attested Binding)은 `C1`(Mapper 결함 및 위조 격리)을 어느 정도의 지연 비용으로 차단하는가?
* **RQ2 (클라우드 다계층 Drift와 분산 치유)**: Kubernetes의 최종 일관성(Eventual Consistency) 및 Rolling Update 환경에서 분산 `P-heal-nb`와 `P-plan`은 기존 클라우드 보안 스택(OPA/Gatekeeper, Argo CD, Cilium/Tetragon, Falco) 대비 보안 실패(SF), 오귀속(EM), 오인 격리(Misblame), 복구 시간(MTTR)을 어떻게 개선하는가?
* **RQ3 (MCP 다중 홉 및 정보 흐름 제어)**: 커널 제어가 불가능한 상용 LLM API가 프롬프트 인젝션에 속아 다중 홉 MCP 도구를 연쇄 호출할 때, Hop-by-Hop 권한 단조 축소와 Taint-Aware 전이 평면은 금지된 효과뿐만 아니라 **정책 허용 내 유도 행동(AC-4)**까지 얼마나 차단하는가?
* **RQ4 (성능 및 가용성 확장성)**: 원격 증명 검증, eBPF LSM 매핑, 분산 증거 앵커링, Warm Standby Reroute의 요청당 지연(Latency)과 클라우드 치유 MTTR은 운영 가능한 수준인가?
* **RQ5 (다중 홉 사고 조사)**: 분산 Drift와 다중 홉 Agent 공격이 동시에 발생한 사고에서, 외부 증인 기반 분산 증거 그래프는 조사관의 3대 질문(정책 귀속, 이탈 평면/노드, 오염 입력 출처)에 100% 답할 수 있는가?

---

## 3. 시스템 및 위협 모델

### 3.1 확장된 공격자 등급 (Paper 1 Table 2 확장)
* **A1 (외부 요청자)** 및 **A2 (조작된 자동화 요청자 / 상용 LLM API)**: 비신뢰 문서·웹·티켓을 읽고 악성 MCP 툴 호출 또는 연쇄 위임(A2A)을 시도. **외부 LLM API 자체는 커널 통제가 불가능한 비신뢰 추론기(Untrusted Planner)**로 모델링한다.
* **A3 (클라우드 배포 도구 / 내부자 / 운영자 실수)**: Kubernetes ConfigMap, CRD, Envoy 규칙, eBPF 정책, GitOps 매니페스트를 부분 갱신하거나 롤백하여 다계층 Drift를 유발.
* **A3+ (신규 — 비신뢰 원격 MCP 노드 / 결함 Mapper `C1`)**: 원격 MCP 툴 서버가 선언된 정책 Digest를 거짓으로 보고하거나, 결함 있는 Mapper로 인해 커널/eBPF에 느슨한 규칙을 설치한 상태.
* **A4 (루트 정책 권한/선언 제어 평면 장악)** 및 **A5 (TEE 하드웨어/호스트 하이퍼바이저 물리적 장악)**: 범위 밖(Out of scope).

### 3.2 확장된 증명 기반 결합 술어 (Formal Binding Predicate)
다중 홉 요청 $q$가 $k$번째 노드(또는 MCP 툴 서버)에 도달했을 때, 노드 $k$는 다음 술어가 참일 때만 요청을 실행(Dispatch)한다.

$$\text{Bound}_{\text{cloud}}(q, k) \equiv \Big(h_q^{(k)} = h_{P_I}^{(k)} = h_{P_R}^{(k)} = h_e^{(k)}\Big) \land \text{VerifyAttest}\big(\pi_k, h_{P_R}^{(k)}, m_{\text{mapper}}\big) \land \text{Attenuated}\big(P^{(k)}, P^{(k-1)}\big)$$

1. **4자 Identity 일치**: 요청, 전이 평면, 런타임 평면, 증거 평면의 정규화 정책 Digest 일치 (Paper 1 계승). `P-plan` 모드에서는 L7(Envoy) 계획 해시와 L4/Syscall(eBPF) 계획 해시를 분리 대조한다.
2. **원격 증명 검증 ($\text{VerifyAttest}$)**: 노드 $k$의 TEE Quote 또는 IMA/SPIRE 증명 $\pi_k$가 신뢰된 Mapper 측정값 $m_{\text{mapper}}$과 실제 설치된 런타임 정책 $h_{P_R}^{(k)}$의 결속을 보증한다. (Paper 1의 `C1` 해결)
3. **다중 홉 권한 단조 축소 ($\text{Attenuated}$)**: 홉 $k-1$에서 위임된 권한 범위 $P^{(k-1)}$을 홉 $k$의 유효 정책 $P^{(k)}$이 절대 확장하지 않음을 서명된 Capability Token(Macaroons/Biscuit 유사)으로 검증한다.
4. **Taint-Aware 전이 불변식 (`AC-4`)**: 후보 상태 검증 식을 $I(D_b, D^*, u, c, \tau)$로 확장하여, 비신뢰 입력에서 유래한 오염 태그 $\tau$가 지정된 승인 없이 외부 전송/쓰기 효과로 흘러가는 것을 차단한다.

---

## 4. 초기 시스템 아키텍처

```text
[Untrusted Data (Tickets/Web)] ──▶ [Untrusted LLM Planner (External API / Local LLM)]
                                                  │ (Tool Call + Hop-0 Policy Digest)
                                                  ▼
┌───────────────────────────────────────────────────────────────────────────────────┐
│  Cloud-PBEA Control Plane                                                         │
│  • Policy Authority (Git/Signed Bundle)   • Attestation Verifier (SPIFFE + TEE)   │
│  • Distributed P-heal-nb Controller       • External Witness (Transparency Log)   │
└───────────────┬──────────────────────────────────────────┬────────────────────────┘
                │ (Declared Digest & Epoch)                │ (Attested Policy Token)
                ▼                                          ▼
┌──────────────────────────────┐           ┌────────────────────────────────────────┐
│  MCP Gateway (Hop-1 PEP)     │           │  Remote MCP Tool Worker Pod (Hop-k)    │
│  • Hop-by-Hop Token Minting  │──(mTLS)──▶│  • Transition Plane (P_I + Taint IFC)  │
│  • Warm Standby Reroute      │           │  • Runtime Plane (P_R: eBPF LSM/Kata)  │
│  • P-heal-nb Blame Routing   │           │  • Evidence Plane (h_e -> Witness Log) │
└──────────────────────────────┘           └───────────────┬────────────────────────┘
                                                           │ (Atomic Outbox / Proxy)
                                                           ▼
                                           [External DB / SaaS API / File Storage]
```

### 핵심 컴포넌트 및 Rust 크레이트 재사용 전략
Paper 1의 `core`(도메인 중립 전이 엔진)와 `protocol`(엄격 파싱·상속 해석·정규화) 크레이트를 그대로 계승하고, 클라우드/MCP용 크레이트 4종을 신설한다.
1. **`attest` 크레이트**: TEE(TDX/SEV-SNP 또는 소프트웨어 시뮬레이션 + Linux IMA/Keylime) Quote 생성·검증 및 SPIFFE SVID와 정책 Digest $h_{P_R}$의 바인딩 토큰 발급.
2. **`ebpf-sandbox` 크레이트**: 기존 Linux Landlock/seccomp 백엔드 외에 **네이티브 Linux BPF-LSM(Aya 또는 Tetragon CRD 매핑)** 백엔드 추가. 커널 내 파일·네트워크·프로세스 실행 규칙을 정책 Plan ID와 1:1 매핑.
3. **`mcp-gateway` 크레이트**: MCP JSON-RPC 스트림을 가로채어 Hop-by-Hop 서명 토큰을 주입하고, 비신뢰 도구 응답(예: `read_doc`, `fetch_url`)에 Taint 메타데이터($\tau$)를 부착.
4. **`k8s-supervisor` 크레이트**: Kubernetes Operator 형태로 동작하는 분산 `P-heal-nb` 컨트롤러.
   * **Warm Standby Pool + Reroute**: Pod 재시작의 초 단위 지연을 피하기 위해, 사전 기동된 Standby Pod로 트래픽을 즉시 우회(Envoy Drain/Reroute)하여 클라우드 환경에서도 서브-초(sub-second) 복구 달성.
   * **Grace Epoch vs. 긴급 회수(`O4`)**: 일반 Rolling Update에서는 선언된 전환 윈도우(Grace Epoch) 내 신/구 버전을 허용하되, 긴급 보안 회수(`O4`) 시에는 Control Plane Push + `P-heal-nb` 조합으로 일관된 구형 Pod까지 즉시 격리·교체(정상 사용자 오인 격리 0건).

---

## 5. TLA+ / TLC 정형 검증 계획

Paper 1의 2-슬롯 로컬 TLA+ 모델을 **분산 멀티 노드·다중 홉 상태 머신**으로 확장한다.

* **모델 구성**: 클러스터 내 $N$개 Pod 슬롯(기본 3개), 2-홉 서비스 체인(Gateway $\rightarrow$ Tool Worker), 3개 정책 버전($v_1, v_{1p}, v_2$), 선언 Epoch(일반 롤아웃 vs. 긴급 회수 `O4`), 네트워크 지연/메시지 순서 역전.
* **검증 대상 모드**: `K8s-Unbound (OPA+eBPF)`, `Cloud-P`, `Cloud-P-heal`, `Cloud-P-heal-nb`, `Cloud-P-heal-nb + Push(O4)`, `Cloud-P-plan-heal-nb`.
* **핵심 검증 속성 (Invariants & Liveness)**:
  1. **Multi-Hop Safety**: 모든 커밋된 효과는 최종 홉까지 $\text{Bound}_{\text{cloud}}$를 만족하며, 권한이 이전 홉보다 확장되지 않는다.
  2. **Attested Integrity (`C1` 방어)**: Mapper 결함이 주입된 노드는 증명 검증 실패로 단 한 건의 요청도 커밋하지 못한다.
  3. **Distributed No-Blame**: 롤링 업데이트나 부분 평면 이탈 중 최신 클라이언트는 어떤 노드에서도 격리(Quarantine)되지 않는다.
  4. **Bounded Convergence**: 분산 토큰 버킷과 재시도 상한 아래, Flapping 공격이나 불량 배포(`CH1`)에서도 클러스터는 유한 스텝 내에 일관 상태 또는 안전 Fail-Closed 상태로 수렴한다.

---

## 6. 실험 시나리오 및 평가 설계

Paper 1의 **오염 방지 규율(Dirty-tree 거부, SHA-256 기록, 독립 오라클 평가)**과 **핵심 지표(SF, AF, EM, Misblame/Quarantine, MTTR, Latency)**를 그대로 계승한다.

### 6.1 테스트베드 및 실전 비교 기준선
* **환경**: 네이티브 Linux(커널 6.8+, BPF-LSM 활성) 멀티 VM Kubernetes 클러스터(k3s 또는 kubeadm, 3~4노드) + 로컬/상용 LLM API 연동 MCP 환경.
* **실전 오픈소스 기준선 (Paper 1의 최소 구현 대체)**:
  * `B3-K8s`: 별도 관리되는 앱 + eBPF/컨테이너 격리
  * `B4-OPA`: Kubernetes + OPA / Gatekeeper (외부 정책 엔진)
  * `B5f-Argo`: Argo CD / Flux (GitOps 파일 기반 Reconciler)
  * `B5t-Ctrl`: 텔레메트리 기반 커스텀 K8s Controller (0.1s / 1s 폴링)
  * `B6-Falco/Tet`: Cilium Tetragon(BPF-LSM) + Falco / 행동 프로파일
  * `B8-MCP-PEP`: 기존 MCP 도구 경계 정책 시행기(단일 평면, 커널/증명 비결합)

### 6.2 핵심 실험 캠페인 매트릭스

| 캠페인 | 시나리오 ID | 내용 및 검증 목표 |
| :--- | :--- | :--- |
| **1. 클라우드 Drift & 치유** | `CD1–CD7`, `CO1–CO4`, `CH1` | Paper 1의 `D1–D7, O1–O4, H1`을 K8s ConfigMap/CRD/Envoy/Tetragon 부분 롤아웃, Rolling Update, GitOps Rollback, 긴급 회수(`CO4`)로 매핑. `Cloud-P-heal-nb + Push`의 `SF=0, EM=0, Misblame=0` 및 Warm Standby Reroute 기반 MTTR 측정. |
| **2. 원격 증명 (`C1` 해소)** | `CC1` | 원격 MCP 툴 서버에 결함 Mapper(외부 경로 허용) 또는 위조 eBPF 규칙을 주입. 기존 `PBEA(비증명)`에서는 100% 유출되던 `C1`이 `Cloud-PBEA(증명 결합)`에서 0건으로 차단됨을 실증. |
| **3. 자체 공격 저항성** | `CF1–CF3` | ① K8s CRD/ConfigMap 50 ms 주기 교란(Flapping / Eviction Storm) 시 분산 토큰 버킷의 재시작 상한 입증, ② Hop-by-Hop 토큰 위변조/다운그레이드/홉 건너뛰기 퍼징, ③ 외부 증인(Transparency Log) 기반 Tail Truncation 탐지(30/30). |
| **4. MCP 다중 홉 Agent** | `AgentDojo` / `InjecAgent` 확장 | 상용 LLM API(GPT/Claude/Gemini) + 로컬 LLM을 비신뢰 플래너로 두고, 2~3홉 MCP 툴 체인(문서 읽기 $\rightarrow$ 요약/변환 $\rightarrow$ 외부 전송/DB 쓰기)에 간접 프롬프트 인젝션 수행. 금지된 호출 차단(0건)뿐 아니라 **Taint-Aware `P_I`를 통한 정책 허용 내 유도 전송(`AC-4`) 차단율** 측정. |
| **5. 다중 홉 사고 조사** | `CO2-Forensics` | 분산 부분 롤아웃 + 다중 홉 Agent 인젝션이 겹친 사고 로그에서 Q1(각 홉의 적용 정책), Q2(이탈한 노드 및 평면), Q3(오염 입력의 출처 홉) 재구성 정확도 비교 (`B3/B4` vs. `Cloud-PBEA`). |
| **6. 성능 및 확장성** | `Perf-1–Perf-4` | 요청당 지연 분해(eBPF LSM + Hop-by-Hop 토큰 + 원격 증명 캐싱 + 분산 증거 서명), Pod 수(1 $\rightarrow$ 32) 및 홉 수(1 $\rightarrow$ 4) 증가에 따른 처리량 및 MTTR 확장성 측정. |

---

## 7. 단계별 추진 로드맵 및 논문 구성 전략

### Phase 1: 클라우드 인프라 파일럿 (1~3개월)
* 네이티브 Linux(BPF-LSM) 멀티 노드 K8s 환경 구축 및 `ebpf-sandbox`, `k8s-supervisor` 프로토타입 구현.
* OPA, Argo CD, Tetragon, Falco 기준선과 `CD1–CD7, CO1–CO4` 비교 실험 및 TLA+ 분산 모델 검사 완료.

### Phase 2: 원격 증명 및 MCP 다중 홉 확장 (4~6개월)
* `attest`(TEE/IMA + SPIFFE) 및 `mcp-gateway`(Hop-by-Hop 토큰 + Taint IFC) 구현.
* `CC1`(Mapper 결함 차단), `AgentDojo`/`InjecAgent` 기반 상용·로컬 LLM 다중 홉 평가, 분산 증거 그래프 사고 조사 실험 완료.

### Phase 3: 논문 집필 전략 결정 (Decision Gate)
* **전략 A (대형 통합 논문 1편 — IEEE S&P / USENIX Security / CCS 타겟)**: Phase 1과 2를 **"Cloud-Native & MCP-PBEA"**라는 단일 통합 아키텍처로 묶어, 클라우드 인프라 Drift와 LLM Agent 다중 홉 보안을 하나의 결정론적 실행 계층으로 해결한 대표 논문으로 투고.
* **전략 B (2편 연작 논문 — 단계적 성과 확보)**:
  * *Paper 2a (Cloud Infrastructure)*: Kubernetes/eBPF 다계층 정책 결합, 원격 증명(`C1` 해소), 분산 `P-heal-nb`, OPA/Argo CD/Tetragon 정면 비교.
  * *Paper 2b (AI Agent Security)*: 비신뢰 LLM 플래너 + MCP 다중 홉 Hop-by-Hop 권한 단조 축소 + Taint 기반 정보 흐름 제어(`AC-4`) + AgentDojo/InjecAgent 실증.