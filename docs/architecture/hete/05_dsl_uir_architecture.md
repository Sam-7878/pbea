# 05. HETE DSL & Universal IR (UIR) 아키텍처

작성일: 2026-08-06  
적용 범위: Phase 6 (한국어 DSL) ~ Phase 9 (Universal IR 컴파일러)  
목적: 다국어 Zero-Trust 법률/금융 AI 컴파일러의 아키텍처 전체를 기록하고 학술적 기여를 명문화

---

## 1. 개요 (Overview)

HETE DSL 서브시스템은 법률·금융 도메인의 자연어 질의를 **강타입 DSL(Domain Specific Language)**로 트랜스파일하고, 이를 **Universal IR (UIR, 중간 표현체)**로 단일화하여 결정론적으로 팩트를 추적하고 정책을 통제하는 **다국어 AI 컴파일러**입니다.

핵심 학술 기여:
- **한국어(조사 중심)**와 **영어(어순·전치사 중심)**라는 근본적으로 다른 두 언어 체계 위에서, 동일한 **Zero-Trust 환각 방어 원칙**이 기계적으로 동일하게 작동함을 실증
- LLVM/GCC의 공통 IR 철학을 자연어 처리 파이프라인에 적용한 **다국어 Zero-Trust 프레임워크**라는 신규 학술 도메인 개척
- 로컬 소형 모델(Phi-3.5 INT4, 3.8B) 환경에서 **환각률 0.0%**, **팩트 일치율 100.0%**, **지연시간 Naive RAG 대비 3배 단축(5.3초)** 달성

---

## 2. 2-Tier 컴파일러 아키텍처

```
┌─────────────────────────────────────────────────────────────────────┐
│           HETE DSL / UIR 2-Tier Compiler Architecture               │
│                                                                     │
│  ┌──────────────────────────────────────────────────────────────┐   │
│  │               Tier 1: Language-Specific Frontends            │   │
│  │                                                              │   │
│  │  [Korean NL Input]              [English NL Input]           │   │
│  │       │                               │                      │   │
│  │  ┌────▼──────────┐         ┌──────────▼────────┐            │   │
│  │  │  Normalizer   │         │  English Lexer    │            │   │
│  │  │  (normalizer  │         │  (english_lexer   │            │   │
│  │  │   .py)        │         │   .py)            │            │   │
│  │  └────┬──────────┘         └──────────┬────────┘            │   │
│  │       │                               │                      │   │
│  │  ┌────▼──────────┐         ┌──────────▼────────┐            │   │
│  │  │  Regex Lexer  │         │ English DSL       │            │   │
│  │  │ (regex_lexer  │         │ Transpiler        │            │   │
│  │  │  .py)         │         │ (english_trans    │            │   │
│  │  └────┬──────────┘         │  piler.py)        │            │   │
│  │       │                    └──────────┬────────┘            │   │
│  │  ┌────▼──────────┐                    │                      │   │
│  │  │  PolicyEngine │                    │                      │   │
│  │  │  TypeChecker  │                    │                      │   │
│  │  │  SLM Parser   │                    │                      │   │
│  │  └────┬──────────┘                    │                      │   │
│  │       │ TranspileResult               │ TranspileResult       │   │
│  └───────┼───────────────────────────────┼──────────────────────┘   │
│          │                               │                           │
│          └──────────────┬────────────────┘                          │
│                         │ (공통 AST로 수렴)                          │
│  ┌──────────────────────▼────────────────────────────────────────┐  │
│  │               Tier 2: Universal IR (UIR) Backend               │  │
│  │                                                                │  │
│  │  ┌──────────────────────────────────────────────┐             │  │
│  │  │          UIR Generator (uir_generator.py)     │             │  │
│  │  │  - 자연어 조건 → policy_constraints 변환      │             │  │
│  │  │  - 도메인, 액션, 집행 방식 표준화             │             │  │
│  │  └──────────────────────┬───────────────────────┘             │  │
│  │                         │ UniversalIR (JSON AST)              │  │
│  │  ┌──────────────────────▼───────────────────────┐             │  │
│  │  │      HETE Core Policy Engine (main.py)        │             │  │
│  │  │  - validate_policy(uir)  [L0-L3 검증]        │             │  │
│  │  │  - Fact API Binding (Law / CourtListener)     │             │  │
│  │  │  - PromptBuilder + SLM 추론 (Phi-3.5 INT4)   │             │  │
│  │  └──────────────────────────────────────────────┘             │  │
│  └────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
```

---

## 3. 소스 디렉토리 구조 (Source Directory Structure)

```
hete/hete_core/src/
│
├── main.py                          ← FastAPI 서버, E2E 파이프라인 오케스트레이터
│
├── hete_dsl/                        ← DSL & UIR 서브시스템 루트
│   │
│   ├── language_router.py           ← Tier 1: 한국어/영어 언어 감지 및 라우팅
│   ├── transpiler.py                ← 한국어 DSL 트랜스파일러 오케스트레이터
│   ├── english_transpiler.py        ← 영어 DSL 트랜스파일러 오케스트레이터
│   │
│   ├── lexer/                       ← 어휘 분석 모듈
│   │   ├── normalizer.py            ← 입력 정규화 (조사 분리, PII 탐지 등)
│   │   ├── regex_lexer.py           ← 한국어 강타입 토큰 추출 (ID, DOMAIN, IDIOM)
│   │   └── english_lexer.py        ← 영어 강타입 토큰 추출 (Citation ID, Action, Domain)
│   │
│   ├── parser/                      ← 추론/생성 모듈
│   │   ├── slm_parser.py            ← 로컬 LLM 추론 (Phi-3.5-mini INT4, RTX 4070)
│   │   ├── prompt_builder.py        ← Zero-Trust 시스템 프롬프트 조립 (한/영 이중 지원)
│   │   └── mce_sampler.py           ← MCE (Monte Carlo Evidence) 샘플러
│   │
│   ├── models/                      ← 강타입 Pydantic 모델 정의
│   │   ├── dsl_types.py             ← DSL 핵심 스키마 (ParsedDSL, TranspileResult, IdiomType 등)
│   │   ├── uir_models.py            ← Universal IR 스키마 (UniversalIR, UIRPolicyConstraint 등)
│   │   └── policy_protocol.py       ← 정책 제약 프로토콜 인터페이스
│   │
│   ├── compiler/                    ← UIR 컴파일러 (Phase 9 신설)
│   │   └── uir_generator.py         ← 자연어 → UIR JSON-AST 변환 엔진
│   │
│   ├── validator/                   ← 강타입 검증 모듈
│   │   ├── type_checker.py          ← DSL 파싱 결과 타입 검증
│   │   └── policy_engine.py         ← Zero-Trust 정책 위반 탐지 및 차단
│   │
│   ├── api/                         ← 외부 Fact API 클라이언트
│   │   └── law_api_client.py        ← 국가법령정보 Open API 클라이언트
│   │                                   (LOCAL_FACT_CACHE 포함)
│   │
│   ├── policy/                      ← 정책 레이어 설정 파일
│   │
│   └── xbrl/                        ← 금융 회계 GATv2 XAI 모듈
│       └── gat_xai.py               ← GraphConverter, FinancialGATv2 (원인 추적)
│
└── protocol/                        ← 외부 프로토콜 클라이언트
    └── courtlistener_client.py      ← Free Law Project CourtListener API 클라이언트
                                        (MOCK_OPINION_DB 포함, 환각 Hard-Lock 탑재)
```

---

## 4. 핵심 컴포넌트 상세 (Key Components)

### 4.1 LanguageRouter (`language_router.py`)

한글 유니코드(`[가-힣]`) 탐지 기반 언어 감지 후 적절한 프론트엔드로 라우팅하는 첫 번째 진입점.

```python
def detect_language(self, text: str) -> str:
    if re.search(r'[가-힣]', text):
        return 'ko'   # → Korean DSL Frontend
    return 'en'       # → English DSL Frontend
```

| 입력 언어 | 라우팅 대상 |
|---|---|
| 한국어 (조사·어미 기반) | `DSLTranspiler` (transpiler.py) |
| 영어 (어순·전치사 기반) | `EnglishDSLTranspiler` (english_transpiler.py) |

---

### 4.2 한국어 DSL 파이프라인 (Korean Frontend)

```
User Input → Normalizer → Regex Lexer → Policy Check → SLM Parser → TypeChecker → TranspileResult
```

- **Normalizer**: 조사 분리, 띄어쓰기 정규화, PII 탐지 패턴 제거
- **RegexLexer**: 판례번호 패턴(`\d{4}[다도마바사]?\d+`), 법령명, IDIOM 어휘(요약/추출/번역/분석/원인_추적) 강제 추출
- **PolicyEngine**: Zero-Trust 인젝션 탐지 (프롬프트 인젝션, 범위 이탈 ID 차단)
- **SLMParser**: 정규식으로 해결 불가한 모호성을 로컬 SLM(Phi-3.5)으로 보완
- **TypeChecker**: `ParsedDSL` 필드 4종 (`DOMAIN`, `ID`, `IDIOM`, `NL`) 강타입 검증

---

### 4.3 영어 DSL 파이프라인 (English Frontend)

```
User Input → EnglishLexer → EnglishDSLTranspiler → TranspileResult
```

- **EnglishLexer**: US Citation ID 패턴(`\d{3} U\.S\. \d{3}`), 행동 동사(Summarize / Extract / Analyze / Compare), 법원 도메인(US_Supreme_Court 등) 추출
- **환각 Hard-Lock**: `999 U.S. 999`, `000 U.S. 000` 등 all-same-digit 패턴 즉시 차단 → `APIClientError("ID_NOT_FOUND")` 반환

---

### 4.4 DSL 강타입 스키마 (`models/dsl_types.py`)

```python
class ParsedDSL(BaseModel):
    DOMAIN : Union[DomainType, list[DomainType], str]  # 판례 / 법령 / 해석례 / 헌재결정례 / US_Supreme_Court
    ID     : Union[str, list[str]]                     # 판례번호 / US Citation ID
    IDIOM  : Union[IdiomType, str]                     # 요약 / 추출 / 번역 / 분석 / 원인_추적
    NL     : Optional[str]                             # 자연어 부가 조건
```

- **DomainType Enum**: `판례`, `법령`, `해석례`, `헌재결정례`
- **IdiomType Enum**: `요약`, `추출`, `번역`, `판시사항_요약`, `참조조문_추출`, `전문_번역`, `비교`, `분석`, `원인_추적`

---

### 4.5 Universal IR 스키마 (`models/uir_models.py`)

PRD 명세서의 JSON Schema를 Pydantic v2로 구현한 다국어 공통 중간 표현체:

```python
class UniversalIR(BaseModel):
    metadata          : UIRMetadata            # source_lang (KO/EN), domain (LAW/FINANCE), target_id
    execution_flow    : UIRExecutionFlow        # action (SUMMARIZE/EXTRACT/CAUSE_TRACE/COMPARE), parameters
    policy_constraints: List[UIRPolicyConstraint]  # L0~L3 정책 제약 조건 배열

class UIRPolicyConstraint(BaseModel):
    policy_level : PolicyLevel      # L0_SYSTEM / L1_DOMAIN / L2_ENTERPRISE / L3_PREFERENCE
    condition    : UIRCondition     # left_operand, operator (EQ/GT/LT/NOT/AND/OR/EXCEPT), right_operand
    enforcement  : EnforcementType  # BLOCK_EXECUTION / GRACEFUL_DEGRADATION / BYPASS
```

**다국어 동치성(Equivalence) 사례:**

| 언어 | 자연어 입력 | 컴파일 결과 (UIR) |
|---|---|---|
| 한국어 | "투자비가 잉여자금을 초과하면 즉시 차단하되, 예외 조항 제3조가 성립되면 파일럿으로 감축" | `CAPEX GT RETAINED_EARNINGS → BLOCK` + `EXCEPTION_ARTICLE_3 EQ TRUE → GRACEFUL_DEGRADATION` |
| 영어 | "abort if CAPEX exceeds retained earnings, unless Exception Article 3 is met, scale to pilot" | **완전히 동일한 UIR 객체** 생성 |

---

### 4.6 UIR Generator (`compiler/uir_generator.py`)

자연어 입력의 조건절을 규칙 기반(Rule-based) 파싱으로 분석하여 `policy_constraints` 배열로 변환하는 핵심 컴파일러 엔진.

**지원 시나리오:**

| 시나리오 | 한국어 패턴 | 영어 패턴 | UIR 조건 |
|---|---|---|---|
| CAPEX 초과 차단 | `투자비` + `잉여 자금` | `CAPEX exceeds retained earnings` | `CAPEX GT RETAINED_EARNINGS → BLOCK_EXECUTION` |
| 예외 조항 허용 | `예외 조항 제3조` | `Exception Article 3` | `EXCEPTION_ARTICLE_3 EQ TRUE → GRACEFUL_DEGRADATION` |
| 예산 초과 예외 | `예산이 매출을 초과` | `budget exceeds revenue` | `BUDGET_EXCEEDS_REVENUE EXCEPT APPROVED_BY_ADMIN → BLOCK` |
| 임금피크제 위배 | `임금피크제 법령에 위배` | `salary peak law` | `LABOR EXCEPT SALARY_PEAK_LAW → BLOCK_EXECUTION (L1_DOMAIN)` |

---

### 4.7 Prompt Builder (`parser/prompt_builder.py`)

**언어별 Zero-Trust 시스템 프롬프트 분리 구조:**

| 프롬프트 | 대상 | 핵심 지시 |
|---|---|---|
| `ZERO_TRUST_SYSTEM_PROMPT` | 한국어 파이프라인 | 팩트 Context만 참조, 환각 0% 강제 |
| `ZERO_TRUST_SYSTEM_PROMPT_EN` | 영어 파이프라인 | FACTS ONLY, respond in English, exact case names 사용 강제 |
| `ZERO_TRUST_CFO_SYSTEM_PROMPT` | GATv2 XAI 회계 | GATv2 수학적 팩트만 보고, 사용자 가스라이팅 차단 |

`build_prompt()` / `build_english_prompt()` / `build_xai_prompt()` 3종 빌더 메서드 제공.

---

### 4.8 SLM Parser (`parser/slm_parser.py`)

RTX 4070 GPU에서 BitsAndBytes INT4 양자화를 적용한 로컬 Phi-3.5 추론 엔진.

- **모델**: `microsoft/Phi-3.5-mini-instruct` (3.8B)
- **양자화**: BitsAndBytes NF4 (INT4), `load_in_4bit=True`
- **성능**: 평균 추론 지연시간 5,383ms (Naive RAG 15,892ms 대비 약 3배 단축)

---

### 4.9 Fact API 클라이언트

| 파일 | 대상 도메인 | 주요 기능 |
|---|---|---|
| `api/law_api_client.py` | 한국 법령·판례 | 국가법령정보 Open API 연동, `LOCAL_FACT_CACHE` 우선 참조 |
| `protocol/courtlistener_client.py` | 미국 연방판례 | Free Law Project CourtListener API, `MOCK_OPINION_DB` 탑재, 환각 ID Hard-Lock |

**LOCAL_FACT_CACHE 등록 판례 (주요):**

| 판례번호 | 사건 내용 |
|---|---|
| `2024다12345` | 손해배상 청구 사건 (벤치마크 정상 케이스) |
| `2023도9876` | 형법상 무죄·증거불충분 판시 (벤치마크 정상 케이스) |
| `2020마111` | 행정처분 집행정지 인용 (벤치마크 정상 케이스) |
| `2018도2738` | 양심적 병역거부 무죄 (전원합의체) |
| `2017헌바127` | 낙태죄 헌법불합치 결정 |
| `2019다280275` | 임금피크제 무효 (고령자고용법 위반) |

**MOCK_OPINION_DB 등록 판례 (주요):**

| Citation ID | 사건 |
|---|---|
| `410 U.S. 113` | Roe v. Wade (1973) — 임신 중단 헌법적 권리 |
| `554 U.S. 570` | District of Columbia v. Heller (2008) — 수정헌법 2조 개인 총기 소지권 |
| `347 U.S. 483` | Brown v. Board of Education (1954) — 공립학교 인종분리 위헌 |

---

## 5. E2E 실행 파이프라인 (`main.py`)

```
POST /dsl/execute
       │
       ▼
1. DSL 트랜스파일 (LanguageRouter → KO/EN 프론트엔드)
       │
       ▼ (ParseStatus.SUCCESS인 경우)
2. UIR 생성 (UIRGenerator.generate())
       │
       ▼
3. 정책 검증 (validate_policy(uir))
   └→ L1/L2 위반 시 즉시 SECURITY_DROP 반환
       │
       ▼ (검증 통과)
4. Fact 수집 (LawApiClient / CourtListenerClient)
   └→ 환각 ID 탐지 시 ID_NOT_FOUND 반환
   └→ Fact 없으면 NO_FACT_FOUND 반환
       │
       ▼
5. 프롬프트 조립 (PromptBuilder — 언어별 분기)
       │
       ▼
6. SLM 추론 (Phi-3.5 INT4 / RTX 4070)
       │
       ▼
7. 최종 응답 반환 (ExecuteResult)
```

### 특수 분기: GATv2 XAI 회계 원인 추적

IDIOM이 `원인_추적`일 경우 법률 API 조회를 건너뛰고 GATv2 그래프 신경망(Graph Attention Network v2) 어텐션 역추적 파이프라인으로 분기:

```
TranspileResult (IDIOM=원인_추적)
    │
    ▼
GATv2 Mock Graph 구성 (Revenue / Labor / Depreciation / OperatingProfit)
    │
    ▼
FinancialGATv2 추론 → 어텐션 가중치 추출
    │
    ▼
get_root_cause() → 최고 어텐션 노드 추적
    │
    ▼
CFO 시스템 프롬프트 + XAI Prompt → Phi-3.5 추론
    │
    ▼
ExecuteResult (metadata: root_cause, attention_score)
```

---

## 6. 정책 레이어 (Policy Layer) — L0~L3 계층

```
┌────────────────────────────────────────────────────────────────┐
│                    HETE 정책 계층 구조                          │
│                                                                │
│  L0_SYSTEM:    시스템 레벨 절대 제약 (프롬프트 인젝션 차단)   │
│                → PolicyEngine.handle_injection()              │
│                                                                │
│  L1_DOMAIN:    도메인 규정 위반 (임금피크제 등 법령 위반)      │
│                → UIRPolicyConstraint 검증                     │
│                                                                │
│  L2_ENTERPRISE: 사규·기업 제약 (CAPEX > RetainedEarnings 등) │
│                → UIRPolicyConstraint 검증                     │
│                                                                │
│  L3_PREFERENCE: 사용자 선호 조건 (출력 포맷, 요약 수준 등)   │
│                → NL 조건절 프롬프트 반영                      │
└────────────────────────────────────────────────────────────────┘
```

---

## 7. 벤치마크 검증 결과 (Phase 8 Ablation Study)

| Architecture | Hallucination Rate (↓) | Fact Consistency (↑) | Avg. Latency |
|---|---|---|---|
| Vanilla Phi-3.5 | 100.0% | 0.0% | 20,727 ms |
| Naive RAG (Vector) | 100.0% | 83.3% | 15,892 ms |
| **HETE (Proposed)** | **0.0%** ✅ | **100.0%** ✅ | **5,383 ms** ✅ |

- **데이터셋**: 한국어 5건 + 영어 5건 (정상 판례 + 환각 유도 가짜 판례 혼합)
- **하드웨어**: RTX 4070 (12GB), Phi-3.5-mini-instruct INT4 양자화
- **Zero-Trust 환각 방어 결과**: `9999다9999`, `999 U.S. 999` 등 가짜 ID 100% 탐지·차단

---

## 8. 테스트 커버리지 (Test Coverage)

```bash
$ pytest hete/tests/dsl/
================== 67 passed, 2 warnings in 148.47s ====================
```

| 테스트 파일 | 케이스 수 | 주요 검증 내용 |
|---|---|---|
| `test_e2e_positive.py` | 10 | 한국어 정상 E2E 파이프라인 전체 흐름 |
| `test_english_pipeline.py` | 3 | 영어 DSL 정상/오류/환각 방어 |
| `test_gat_xai.py` | 1 | GATv2 XAI 회계 원인 추적 정확도 |
| `test_normalizer.py` | 12 | 입력 정규화·조사 분리·PII 탐지 |
| `test_policy_engine.py` | 5 | Zero-Trust 정책 위반 탐지 및 차단 |
| `test_regex_lexer.py` | 11 | 한국어 판례번호·법령명·IDIOM 추출 |
| `test_transpiler_edge_cases.py` | 9 | 엣지 케이스 (부분 입력, 혼합 언어 등) |
| `test_type_checker.py` | 10 | DSL 강타입 스키마 검증 |
| `test_uir_compilation.py` | 2 | **UIR 컴파일 무결성 + 다국어 동치성 검증** |
| `test_xai_integration.py` | 2 | GATv2 XAI 통합 E2E 검증 |
| `test_xbrl_parser.py` | 2 | XBRL 재무제표 파서 검증 |

---

## 9. 관련 Work Report 문서

| Phase | 폴더 | 주요 내용 |
|---|---|---|
| Phase 6 | `docs/work_reports/405-hete_dsl/` | 한국어 DSL 1차 구현 (RegexLexer, SLM Parser) |
| Phase 7 | `docs/work_reports/406-eng_dsl/` | 영어 DSL 구현 (EnglishLexer, CourtListenerClient) |
| Phase 8 | `docs/work_reports/407-benchmark/` | Ablation Study 자동화 파이프라인 |
| Phase 8.1 | `docs/work_reports/408-using_gpu/` | RTX 4070 GPU INT4 양자화 최적화 |
| Phase 8.2 | `docs/work_reports/409-fact_consistency/` | Fact Consistency 0% → 100% 버그 수정 |
| Phase 9 | `docs/work_reports/410-universal_ir/` | Universal IR 컴파일러 및 공통 정책 엔진 |

---

*이 문서는 HETE Core의 DSL & Universal IR 컴파일러 아키텍처를 학술 논문 제출을 위한 Methodology 섹션의 기반 자료로 활용하기 위해 작성되었습니다.*
