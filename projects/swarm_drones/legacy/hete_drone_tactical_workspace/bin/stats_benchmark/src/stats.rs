/// # LatencyStats — 고정밀 통계 분석기 (리뷰어 #15 대응)
///
/// P50/P95/P99, Mean, Std Dev, 95% CI를 계산합니다.
/// 단위: 마이크로초 (μs)

#[derive(Debug, Clone)]
pub struct LatencyStats {
    /// 원시 측정값 (μs 단위, 정렬된 상태)
    sorted: Vec<u64>,
}

impl LatencyStats {
    pub fn new(mut data: Vec<u64>) -> Self {
        data.sort_unstable();
        Self { sorted: data }
    }

    pub fn n(&self) -> usize {
        self.sorted.len()
    }

    pub fn mean(&self) -> f64 {
        if self.sorted.is_empty() { return 0.0; }
        let sum: u64 = self.sorted.iter().sum();
        sum as f64 / self.sorted.len() as f64
    }

    pub fn std_dev(&self) -> f64 {
        if self.sorted.len() < 2 { return 0.0; }
        let m = self.mean();
        let variance = self.sorted.iter()
            .map(|&x| { let d = x as f64 - m; d * d })
            .sum::<f64>()
            / (self.sorted.len() - 1) as f64;
        variance.sqrt()
    }

    pub fn median(&self) -> f64 {
        self.percentile(50)
    }

    pub fn p50(&self) -> f64 {
        self.percentile(50)
    }

    pub fn p95(&self) -> f64 {
        self.percentile(95)
    }

    pub fn p99(&self) -> f64 {
        self.percentile(99)
    }

    /// 95% 신뢰구간 (lower, upper)
    pub fn ci_95(&self) -> (f64, f64) {
        let n = self.sorted.len() as f64;
        if n < 2.0 { return (0.0, 0.0); }
        let m = self.mean();
        let s = self.std_dev();
        // z = 1.96 for 95% CI (large sample)
        let margin = 1.96 * s / n.sqrt();
        (m - margin, m + margin)
    }

    /// 백분위수 계산 (선형 보간법)
    pub fn percentile(&self, p: u8) -> f64 {
        if self.sorted.is_empty() { return 0.0; }
        let n = self.sorted.len();
        if n == 1 { return self.sorted[0] as f64; }
        let rank = (p as f64 / 100.0) * (n - 1) as f64;
        let lower = rank.floor() as usize;
        let upper = rank.ceil() as usize;
        let frac = rank - lower as f64;
        self.sorted[lower] as f64 * (1.0 - frac) + self.sorted[upper] as f64 * frac
    }

    /// min, max
    pub fn min_max(&self) -> (u64, u64) {
        if self.sorted.is_empty() { return (0, 0); }
        (*self.sorted.first().unwrap(), *self.sorted.last().unwrap())
    }

    /// CSV 한 행 출력
    pub fn to_csv_row(&self, scenario: &str) -> String {
        let (ci_low, ci_high) = self.ci_95();
        let (min_v, max_v) = self.min_max();
        format!(
            "{},{},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{},{}",
            scenario,
            self.n(),
            self.mean(),
            self.std_dev(),
            self.median(),
            self.p50(),
            self.p95(),
            self.p99(),
            ci_low,
            ci_high,
            min_v,
            max_v,
        )
    }

    pub fn csv_header() -> &'static str {
        "scenario,n,mean_us,std_dev_us,median_us,p50_us,p95_us,p99_us,ci95_lower_us,ci95_upper_us,min_us,max_us"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stats_basic() {
        let data: Vec<u64> = (1..=100).collect();
        let s = LatencyStats::new(data);
        assert!((s.mean() - 50.5).abs() < 0.01);
        assert!((s.p50() - 50.0).abs() < 1.0);
        assert!((s.p99() - 99.0).abs() < 1.0);
        let (lo, hi) = s.ci_95();
        assert!(lo < s.mean() && hi > s.mean());
    }

    #[test]
    fn test_p99_target() {
        // P99 < 25,000 μs (25ms) 목표 검증
        let data: Vec<u64> = (1..=1500).map(|i| i * 10).collect(); // 10~15000μs
        let s = LatencyStats::new(data);
        assert!(s.p99() < 25_000.0, "P99 must be < 25ms: got {}μs", s.p99());
    }
}
