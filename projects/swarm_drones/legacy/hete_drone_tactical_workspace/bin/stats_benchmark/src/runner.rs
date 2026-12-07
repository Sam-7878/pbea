/// # BenchmarkRunner — 범용 시나리오 러너 (리뷰어 #15 대응)
///
/// `N`회 반복 트랜잭션을 실행하고 각 단계 지연 시간을 μs 단위로 측정합니다.
/// 측정 단계 분리: L_facade + L_execute + L_reconcile = L_total

use std::time::Instant;
use crate::stats::LatencyStats;

/// 단일 트랜잭션 측정 결과
#[derive(Debug, Clone)]
pub struct TxMeasurement {
    pub facade_us: u64,
    pub execute_us: u64,
    pub reconcile_us: u64,
    pub total_us: u64,
    pub success: bool,
}

/// 벤치마크 러너 결과
pub struct RunResult {
    pub scenario_name: String,
    pub measurements: Vec<TxMeasurement>,
}

impl RunResult {
    pub fn total_stats(&self) -> LatencyStats {
        LatencyStats::new(self.measurements.iter().map(|m| m.total_us).collect())
    }

    pub fn facade_stats(&self) -> LatencyStats {
        LatencyStats::new(self.measurements.iter().map(|m| m.facade_us).collect())
    }

    pub fn execute_stats(&self) -> LatencyStats {
        LatencyStats::new(self.measurements.iter().map(|m| m.execute_us).collect())
    }

    pub fn reconcile_stats(&self) -> LatencyStats {
        LatencyStats::new(self.measurements.iter().map(|m| m.reconcile_us).collect())
    }

    pub fn success_rate(&self) -> f64 {
        let ok = self.measurements.iter().filter(|m| m.success).count();
        ok as f64 / self.measurements.len() as f64 * 100.0
    }

    pub fn to_csv_rows(&self) -> Vec<String> {
        vec![
            self.total_stats().to_csv_row(&format!("{}_total", self.scenario_name)),
            self.facade_stats().to_csv_row(&format!("{}_facade", self.scenario_name)),
            self.execute_stats().to_csv_row(&format!("{}_execute", self.scenario_name)),
            self.reconcile_stats().to_csv_row(&format!("{}_reconcile", self.scenario_name)),
        ]
    }
}

/// 시간을 측정하는 헬퍼 매크로
#[macro_export]
macro_rules! timed_block {
    ($block:block) => {{
        let _start = std::time::Instant::now();
        let _result = $block;
        (_start.elapsed().as_micros() as u64, _result)
    }};
}

/// `Instant` 기반 단순 타이머
pub struct Timer {
    start: Instant,
}

impl Timer {
    pub fn new() -> Self {
        Self { start: Instant::now() }
    }

    pub fn elapsed_us(&self) -> u64 {
        self.start.elapsed().as_micros() as u64
    }

    pub fn reset(&mut self) {
        self.start = Instant::now();
    }
}

impl Default for Timer {
    fn default() -> Self {
        Self::new()
    }
}
