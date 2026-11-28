//! Task 205 W04 benchmark blocks. Each invocation is one independent process
//! block and prints one JSON line. The driver (run_perf.py) rotates order.
//!
//!   p205_bench payment MODE PROFILE WORKLOAD [--profiled]
//!     MODE: access-only|transition-only|runtime-only|unbound|full
//!     PROFILE: legacy-204|compile-once|optimized
//!     WORKLOAD: state1|state128|state1024|state8192|allowed-io|net-io
//!   p205_bench startup UNVEIL_RULES ENDPOINT_RULES ROOT
//!   p205_bench endpoint RULES
//!   p205_bench inventory MODE STATE_N   (205 worker path, MODE b3|p)
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::Instant;

use anyhow::{Context, bail};
use poa_protocol::{
    EffectivePolicy, EndpointRule, NetworkPolicy, OsBackend, UnveilPath, policy_digest,
};
use poa_verifier_example::{BoundIdentities, ImplProfile, RuntimePlan, Verifier};
use serde_json::{Value, json};

const WARMUP: usize = 100;
const SAMPLES: usize = 500;
const THROUGHPUT_OPS: usize = 2000;

fn platform_backend() -> OsBackend {
    if cfg!(target_os = "openbsd") {
        OsBackend::Openbsd
    } else {
        OsBackend::Linux
    }
}

fn eval_policy() -> anyhow::Result<EffectivePolicy> {
    let schema = poa_protocol::load_schema("protocol/schema/poa-protocol-v1.schema.json")?;
    let mut p =
        poa_protocol::load_and_validate("protocol/examples/hete.verifier.pbea-eval.json", &schema)?;
    p.process_constraints.os_backend = platform_backend();
    Ok(p)
}

fn install(policy: &EffectivePolicy) -> anyhow::Result<bool> {
    let mut s = poa_sandbox::StartupEnforcement::default();
    match policy.process_constraints.os_backend {
        OsBackend::Linux => {
            s.prepare(&poa_sandbox::LinuxBackend, policy)?;
            s.listener_initialized = true;
            s.enforce_after_listener(&poa_sandbox::LinuxBackend, policy)?;
        }
        OsBackend::Openbsd => {
            s.prepare(&poa_sandbox::OpenBsdBackend, policy)?;
            s.listener_initialized = true;
            s.enforce_after_listener(&poa_sandbox::OpenBsdBackend, policy)?;
        }
        OsBackend::Noop => bail!("no-op backend not benchmarked"),
    }
    Ok(s.network_kernel_enforced)
}

fn maxrss_kib() -> i64 {
    let mut u: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut u) };
    u.ru_maxrss as i64 // KiB on Linux and OpenBSD
}

fn empty_timer() -> Vec<u64> {
    (0..100)
        .map(|_| {
            let t = Instant::now();
            std::hint::black_box(());
            t.elapsed().as_nanos() as u64
        })
        .collect()
}

fn payment(mode: &str, profile: &str, workload: &str, profiled: bool) -> anyhow::Result<Value> {
    let policy = eval_policy()?;
    let schema: Value = serde_json::from_slice(&std::fs::read(
        "protocol/schemas/pbea-eval-transition-request.json",
    )?)?;
    let profile = ImplProfile::from_name(profile)?;
    let mut verifier = Verifier::with_profile(policy.clone(), schema, profile)?;
    let size: usize = match workload {
        "state128" => 128,
        "state1024" => 1024,
        "state8192" => 8192,
        _ => 1,
    };
    for i in 0..size {
        verifier
            .domain_state
            .committed_assets
            .insert(format!("asset-{i}"), 100);
    }
    let request = json!({"actor":"ubuntu-ledger-gateway","asset":"asset-0","context":{"request_id":"p205-bench","expiry":4102444800_i64,"policy_digest":verifier.policy_digest()},"operation":"verify_transition","payload":{"amount":100,"currency":"USD"}});
    let bytes = serde_json::to_vec(&request)?;
    // Receiver for net-io is created before confinement (bind precedes install).
    let receiver = if workload == "net-io" {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 7878))?;
        Some(std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { break };
                let mut buf = Vec::new();
                let _ = s.read_to_end(&mut buf);
            }
        }))
    } else {
        None
    };
    let runtime = matches!(mode, "runtime-only" | "unbound" | "full");
    let mut net_kernel = false;
    if runtime {
        net_kernel = install(&policy)?;
    }
    if mode == "full" {
        let plan = RuntimePlan::for_policy(&policy)?;
        verifier.bind(BoundIdentities {
            runtime_policy_id: plan.policy_id,
            evidence_policy_id: policy_digest(&policy)?,
        });
    }
    let guarded = matches!(mode, "transition-only" | "unbound" | "full");
    let timer = empty_timer();
    let mut samples = Vec::with_capacity(SAMPLES);
    let mut stages = Vec::new();
    let op = |verifier: &mut Verifier| -> anyhow::Result<Option<poa_verifier_example::StageTimes>> {
        let mut st = None;
        if guarded {
            if profiled {
                let (r, t) = verifier.process_bytes_profiled(&bytes);
                anyhow::ensure!(
                    r.outcome.label() == "commit",
                    "benign operation failed: {:?}",
                    r.outcome
                );
                st = Some(t);
                std::hint::black_box(r);
            } else {
                let r = verifier.process_bytes(&bytes);
                anyhow::ensure!(
                    r.outcome.label() == "commit",
                    "benign operation failed: {:?}",
                    r.outcome
                );
                std::hint::black_box(r);
            }
        } else {
            verifier
                .domain_state
                .committed_assets
                .insert("asset-0".into(), 100);
        }
        match workload {
            "allowed-io" => {
                std::hint::black_box(std::fs::read("/tmp/pbea-eval/allowed/input.json")?);
            }
            "net-io" => {
                let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, 7878))?;
                s.write_all(b"p205-net-io")?;
            }
            _ => {}
        }
        Ok(st)
    };
    for i in 0..(WARMUP + SAMPLES) {
        let t = Instant::now();
        let st = op(&mut verifier)?;
        let ns = t.elapsed().as_nanos() as u64;
        if i >= WARMUP {
            samples.push(ns);
            if let Some(s) = st {
                stages.push(s);
            }
        }
    }
    let t = Instant::now();
    for _ in 0..THROUGHPUT_OPS {
        op(&mut verifier)?;
    }
    let throughput = THROUGHPUT_OPS as f64 / t.elapsed().as_secs_f64();
    drop(receiver);
    Ok(json!({
        "kind":"payment","mode":mode,"profile":profile.name(),"workload":workload,"state_assets":size,
        "profiled":profiled,"warmup":WARMUP,"samples_ns":samples,"timer_empty_ns":timer,
        "stages_ns": if profiled { serde_json::to_value(&stages)? } else { Value::Null },
        "throughput_ops_per_s":throughput,"throughput_ops":THROUGHPUT_OPS,"maxrss_kib":maxrss_kib(),
        "runtime_installed":runtime,"network_kernel_enforced":net_kernel,
        "functional_amount":verifier.domain_state.committed_assets["asset-0"],
        "final_state_hash":poa_verifier_example::adversarial::state_hash(&verifier.domain_state),
    }))
}

fn startup(unveil_n: usize, endpoint_n: usize, root: &str) -> anyhow::Result<Value> {
    let t0 = Instant::now();
    let mut policy = eval_policy()?;
    policy.process_constraints.unveil_paths = (0..unveil_n)
        .map(|i| UnveilPath {
            path: format!("{root}/u{i:04}"),
            permissions: "r".into(),
        })
        .collect();
    policy.network_policy = Some(NetworkPolicy {
        inbound: vec![],
        outbound: (0..endpoint_n)
            .map(|i| EndpointRule {
                protocol: "tcp".into(),
                address: "127.0.0.1".into(),
                port: 20000 + i as u16,
            })
            .collect(),
        dns_enabled: false,
    });
    let t_policy = Instant::now();
    let digest = policy_digest(&policy)?;
    let plan = RuntimePlan::for_policy(&policy)?;
    let t_plan = Instant::now();
    let net_kernel = install(&policy).context("install")?;
    let t_install = Instant::now();
    Ok(json!({
        "kind":"startup","unveil_rules":unveil_n,"endpoint_rules":endpoint_n,
        "load_ns": (t_policy - t0).as_nanos() as u64,
        "digest_plan_ns": (t_plan - t_policy).as_nanos() as u64,
        "install_ns": (t_install - t_plan).as_nanos() as u64,
        "total_in_process_ns": (t_install - t0).as_nanos() as u64,
        "policy_id": digest, "plan_id": plan.plan_id, "backend": plan.backend,
        "network_kernel_enforced": net_kernel, "maxrss_kib": maxrss_kib(),
    }))
}

fn endpoint(rules: usize) -> anyhow::Result<Value> {
    let mut policy = eval_policy()?;
    policy.network_policy = Some(NetworkPolicy {
        inbound: vec![],
        outbound: (0..rules)
            .map(|i| EndpointRule {
                protocol: "tcp".into(),
                address: "127.0.0.1".into(),
                port: 20000 + i as u16,
            })
            .collect(),
        dns_enabled: false,
    });
    let schema: Value = serde_json::from_slice(&std::fs::read(
        "protocol/schemas/pbea-eval-transition-request.json",
    )?)?;
    let verifier = Verifier::new(policy, schema)?;
    // Worst case: the last rule matches.
    let port = 20000 + rules as u16 - 1;
    let addr: std::net::IpAddr = "127.0.0.1".parse()?;
    let timer = empty_timer();
    let mut samples = Vec::new();
    for i in 0..(WARMUP + SAMPLES) {
        let t = Instant::now();
        anyhow::ensure!(verifier.authorize_outbound(addr, port, "tcp"));
        let ns = t.elapsed().as_nanos() as u64;
        if i >= WARMUP {
            samples.push(ns);
        }
    }
    Ok(json!({"kind":"endpoint","rules":rules,"samples_ns":samples,"timer_empty_ns":timer}))
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let out = match args.get(1).map(String::as_str) {
        Some("payment") => payment(
            &args[2],
            &args[3],
            &args[4],
            args.iter().any(|a| a == "--profiled"),
        )?,
        Some("startup") => startup(args[2].parse()?, args[3].parse()?, &args[4])?,
        Some("endpoint") => endpoint(args[2].parse()?)?,
        _ => bail!("usage: see module documentation"),
    };
    println!("{out}");
    Ok(())
}
