use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::time::Instant;

use pbea_open_banking::{
    ActorType, BankingOperation, BankingPayload, BindingMode, BlameMode, ExecutionProfile,
    IdentityCredential, OpenBankingPbeaEngine, OpenBankingRequest, PlaneState, RequestContext,
    compute_gov_hash,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .map(Path::to_path_buf)
        .expect("repo root")
}

fn stats_ns(samples: &mut [u64]) -> (u64, u64, u64, f64) {
    samples.sort_unstable();
    let len = samples.len();
    let p50 = samples[len / 2];
    let p95 = samples[(len * 95) / 100];
    let p99 = samples[(len * 99) / 100];
    let mean = samples.iter().map(|&x| x as f64).sum::<f64>() / len as f64;
    (p50, p95, p99, mean)
}

fn make_engine(
    root: &Path,
    binding_mode: BindingMode,
    profile: ExecutionProfile,
    now: u64,
) -> (OpenBankingPbeaEngine, Vec<u8>) {
    let proto = root.join("projects/open_banking/resources/protocol");
    let planes = PlaneState::load(root, &proto, "hete.open_banking.query_worker").unwrap();
    let mut engine = OpenBankingPbeaEngine::from_planes(
        planes,
        root,
        now,
        binding_mode,
        BlameMode::NoBlame,
        profile,
    )
    .unwrap();
    let cred = IdentityCredential::new_active(
        compute_gov_hash("800101-1234567", "Seoul, South Korea"),
        "8fbc9234-789a-4123-bcde-56789abcdef0".into(),
        ActorType::User,
    );
    let did = cred.service_key.clone();
    engine.state.register_actor(cred).unwrap();
    engine
        .state
        .register_account("555-555-555", did.clone(), "홍길동", 10_000, None)
        .unwrap();

    let req = OpenBankingRequest {
        actor: "kftc-openapi-facade".into(),
        asset: "555-555-555".into(),
        operation: BankingOperation::BalanceInquiry,
        context: RequestContext {
            request_id: "bench_req".into(),
            expiry: now + 3600,
            policy_digest: engine.policy_digest.clone(),
            api_scope: "inquiry".into(),
            request_timestamp: now,
            rate_limit_counter: 1,
        },
        payload: BankingPayload {
            bank_code_std: Some("097".into()),
            account_num: Some("555-555-555".into()),
            requester_did: Some(did),
            ..Default::default()
        },
    };
    let raw = serde_json::to_vec(&req).unwrap();
    (engine, raw)
}

fn bench_engine(
    label: &str,
    root: &Path,
    binding_mode: BindingMode,
    profile: ExecutionProfile,
    warmup: usize,
    iters: usize,
) -> (u64, u64, u64, f64) {
    let now = 1_719_662_000;
    let (mut engine, raw) = make_engine(root, binding_mode, profile, now);
    for _ in 0..warmup {
        let _ = black_box(engine.process_json_bytes_bound(black_box(&raw)));
    }
    engine.audit_log.clear();
    engine.phase2_audit_log.clear();

    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let res = engine.process_json_bytes_bound(black_box(&raw));
        let dt = t0.elapsed().as_nanos() as u64;
        black_box(res);
        samples.push(dt);
    }
    let (p50, p95, p99, mean) = stats_ns(&mut samples);
    println!(
        "{:<28} | n={:<5} | p50={:>8.2} us | p95={:>8.2} us | p99={:>8.2} us | mean={:>8.2} us",
        label,
        iters,
        p50 as f64 / 1000.0,
        p95 as f64 / 1000.0,
        p99 as f64 / 1000.0,
        mean / 1000.0
    );
    (p50, p95, p99, mean)
}

fn main() {
    let root = repo_root();
    println!("=== PBEA Open Banking Fast-Path Benchmark ===");

    let legacy = bench_engine(
        "legacy_per_req_compile",
        &root,
        BindingMode::WholePolicy,
        ExecutionProfile::Legacy,
        20,
        500,
    );
    let opt_b3 = bench_engine(
        "optimized_unbound_b3",
        &root,
        BindingMode::Unbound,
        ExecutionProfile::Optimized,
        500,
        10_000,
    );
    let opt_p = bench_engine(
        "optimized_whole_policy_p",
        &root,
        BindingMode::WholePolicy,
        ExecutionProfile::Optimized,
        500,
        10_000,
    );
    let opt_pp = bench_engine(
        "optimized_plan_bound_pplan",
        &root,
        BindingMode::PlanBound,
        ExecutionProfile::Optimized,
        500,
        10_000,
    );

    // Pure verify_binding_fast() benchmark (10,000 iterations).
    let proto = root.join("projects/open_banking/resources/protocol");
    let planes = PlaneState::load(&root, &proto, "hete.open_banking.query_worker").unwrap();
    let digest = planes.transition_digest.clone();
    for _ in 0..500 {
        let _ = black_box(planes.verify_binding_fast(black_box(&digest), BindingMode::WholePolicy));
    }
    let mut bind_samples = Vec::with_capacity(10_000);
    for _ in 0..10_000 {
        let t0 = Instant::now();
        let res = planes.verify_binding_fast(black_box(&digest), BindingMode::WholePolicy);
        let dt = t0.elapsed().as_nanos() as u64;
        let _ = black_box(res);
        bind_samples.push(dt);
    }
    let (bp50, bp95, bp99, bmean) = stats_ns(&mut bind_samples);
    println!(
        "{:<28} | n=10000 | p50={:>8} ns | p95={:>8} ns | p99={:>8} ns | mean={:>8.1} ns",
        "verify_binding_fast_only", bp50, bp95, bp99, bmean
    );

    let speedup = legacy.0 as f64 / opt_p.0 as f64;
    let binding_overhead_ns = opt_p.0.saturating_sub(opt_b3.0);
    println!(
        "\nSpeedup (legacy / optimized_p p50): {:.2}x | B3 vs P p50 delta: {} ns | P-plan p50: {:.2} us",
        speedup,
        binding_overhead_ns,
        opt_pp.0 as f64 / 1000.0
    );

    assert!(
        opt_p.0 < 10_000,
        "optimized WholePolicy p50 ({} ns) exceeded 10,000 ns target",
        opt_p.0
    );
    assert!(
        bp50 < 100,
        "verify_binding_fast p50 ({bp50} ns) exceeded 100 ns target"
    );
}
