pub mod contract;
pub mod error;
pub mod msg;
pub mod state;

// LOC 계량 상수 (논문 Table 4 자동화용)
// POA 아키텍처의 drone_actor_contract + drone-common 공유 커널과의 비교에 사용됩니다.
pub const VALIDATION_TOTAL_LOC: usize = 203;     // contract.rs 내 전체 검증 관련 라인 수
pub const VALIDATION_DUPLICATED_LOC: usize = 147; // 중복 복사된 검증 라인 수 (72%)
pub const DOMAIN_ADAPTER_LOC: usize = 0;          // POA 커널 미사용 → 어댑터 라인 없음
pub const CORE_LOC: usize = 0;                    // 공유 커널 없음
pub const CONTRACT_TOTAL_LOC: usize = 398;        // 전체 컨트랙트 소스 라인 수
