//! Task 205 worker binary. See `poa_verifier_example::p205`.
//!
//! pbea205_worker --mode b0|b1|b2|b3|p --deploy DIR --data-root DIR --schema FILE
//!                [--inventory N] [--stdio | --listen ADDR] [--audit FILE]
//!                [--fault-mapper-extra-read PATH]
//! First stdout line is a readiness (or startup-failure) record. In --stdio
//! mode the operator plane may send {"admin":"reload","layer":..,"files":..},
//! {"admin":"state"} or {"admin":"exit"}; TCP clients may only send requests
//! and {"admin":"state"}.
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::time::Instant;

use poa_verifier_example::p205::{Mode, Worker, WorkerConfig, since};
use serde_json::{Value, json};

fn arg(args: &[String], key: &str) -> Option<String> {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1).cloned())
}

fn fail(stage: &str, error: anyhow::Error, t0: Instant) -> ! {
    println!(
        "{}",
        json!({"ready":false,"startup_failure":stage,"error":format!("{error:#}"),"startup_ns":since(t0)})
    );
    std::process::exit(3);
}

fn respond(
    worker: &mut Worker,
    line: &[u8],
    operator: bool,
    audit: &mut Option<std::fs::File>,
) -> Option<String> {
    if let Ok(v) = serde_json::from_slice::<Value>(line)
        && let Some(cmd) = v.get("admin").and_then(Value::as_str)
    {
        let out = match (cmd, operator) {
            ("state", _) => {
                json!({"admin":"state","state":worker.state,"invariant_holds":worker.state.valid(),"identities":worker.identities(),
                       "chain": worker.chain.as_ref().map(|c| json!({"seq":c.seq,"head":c.head,"genesis":c.genesis}))})
            }
            ("reload", true) => {
                let layer = v.get("layer").and_then(Value::as_str).unwrap_or("");
                match worker.reload(layer, &v["files"]) {
                    Ok(ids) => json!({"admin":"reload","ok":true,"layer":layer,"identities":ids}),
                    Err(e) => {
                        json!({"admin":"reload","ok":false,"layer":layer,"error":format!("{e:#}")})
                    }
                }
            }
            ("exit", true) => return None,
            _ => {
                json!({"admin":cmd,"ok":false,"error":"operator command not accepted on this channel"})
            }
        };
        return Some(out.to_string());
    }
    let t = Instant::now();
    let evidence = worker.handle(line);
    let elapsed = since(t);
    let record = serde_json::to_value(&evidence).unwrap_or(Value::Null);
    if let Some(f) = audit.as_mut() {
        let _ = writeln!(f, "{record}");
    }
    Some(json!({"evidence":record,"elapsed_ns":elapsed}).to_string())
}

fn main() {
    let t0 = Instant::now();
    let args: Vec<String> = std::env::args().collect();
    let cfg = || -> anyhow::Result<WorkerConfig> {
        Ok(WorkerConfig {
            mode: Mode::parse(&arg(&args, "--mode").ok_or_else(|| anyhow::anyhow!("--mode"))?)?,
            deploy: PathBuf::from(
                arg(&args, "--deploy").ok_or_else(|| anyhow::anyhow!("--deploy"))?,
            ),
            data_root: PathBuf::from(
                arg(&args, "--data-root").ok_or_else(|| anyhow::anyhow!("--data-root"))?,
            ),
            schema_path: PathBuf::from(
                arg(&args, "--schema").ok_or_else(|| anyhow::anyhow!("--schema"))?,
            ),
            inventory_total: arg(&args, "--inventory")
                .map(|s| s.parse())
                .transpose()?
                .unwrap_or(10),
            fault_mapper_extra_read: arg(&args, "--fault-mapper-extra-read"),
            shared_ledger: arg(&args, "--shared-ledger").map(PathBuf::from),
            ledger_think_us: arg(&args, "--ledger-think-us")
                .map(|s| s.parse())
                .transpose()?
                .unwrap_or(0),
        })
    };
    let cfg = cfg().unwrap_or_else(|e| fail("arguments", e, t0));
    let mut worker = Worker::load(&cfg).unwrap_or_else(|e| fail("policy_load", e, t0));
    if args.iter().any(|a| a == "--evidence-chain") {
        let seed = format!(
            "{}|{}|{}",
            std::process::id(),
            chrono::Utc::now().to_rfc3339(),
            worker.identities()["evidence_policy_id"]
        );
        worker.chain = Some(poa_verifier_example::p205::EvidenceChain::new(&seed));
    }
    let t_loaded = since(t0);
    if args.iter().any(|a| a == "--identities-only") {
        // Control-plane resolver output: identities of the deployment, no install.
        println!(
            "{}",
            json!({"identities":worker.identities(),"runtime_plan":worker.plan})
        );
        return;
    }
    let mut audit = arg(&args, "--audit").map(|p| {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .unwrap_or_else(|e| fail("audit_open", e.into(), t0))
    });
    let listener = arg(&args, "--listen")
        .map(|a| TcpListener::bind(a).unwrap_or_else(|e| fail("listener", e.into(), t0)));
    worker
        .install_runtime(&cfg)
        .unwrap_or_else(|e| fail("runtime_install", e, t0));
    println!(
        "{}",
        json!({"ready":true,"mode":cfg.mode,"platform":std::env::consts::OS,"pid":std::process::id(),
               "identities":worker.identities(),"runtime_installed":worker.runtime_installed,
               "evidence_chain_genesis":worker.chain.as_ref().map(|c| c.genesis.clone()),
               "network_kernel_enforced":worker.network_kernel_enforced,
               "load_ns":t_loaded,"startup_ns":since(t0)})
    );
    let _ = std::io::stdout().flush();
    if let Some(listener) = listener {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let Ok(mut out) = stream.try_clone() else {
                continue;
            };
            for line in BufReader::new(stream).split(b'\n') {
                let Ok(line) = line else { break };
                if let Some(resp) = respond(&mut worker, &line, false, &mut audit) {
                    let _ = writeln!(out, "{resp}");
                }
            }
        }
    } else {
        let stdin = std::io::stdin();
        let mut stdout = std::io::stdout();
        for line in stdin.lock().split(b'\n') {
            let Ok(line) = line else { break };
            if line.is_empty() {
                continue;
            }
            match respond(&mut worker, &line, true, &mut audit) {
                Some(resp) => {
                    let _ = writeln!(stdout, "{resp}");
                    let _ = stdout.flush();
                }
                None => break,
            }
        }
    }
}
