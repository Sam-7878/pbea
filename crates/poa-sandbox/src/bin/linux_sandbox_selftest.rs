//! Child-process self-test for the Linux backend (Task 205 W05). Installs a
//! runtime plan and reports which effects succeed afterwards as one JSON line.
//! Usage: linux_sandbox_selftest ROOT ALLOWED_PORT DENIED_PORT [PROMISES...]
#[cfg(target_os = "linux")]
fn main() {
    use poa_protocol::{EndpointRule, NetworkPolicy, OsBackend, ProtocolSpec};
    use poa_sandbox::{LinuxBackend, StartupEnforcement};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    let args: Vec<String> = std::env::args().collect();
    let root = &args[1];
    let allowed: u16 = args[2].parse().unwrap();
    let denied: u16 = args[3].parse().unwrap();
    let promises: Vec<String> = args[4..].to_vec();
    let mut policy: ProtocolSpec = serde_json::from_value(serde_json::json!({
      "$schema":"https://schema.hete.io/poa/v1.json","protocol_id":"selftest","version":"1.0.0","mode":"production",
      "operations":[{"name":"op","allowed_actors":["a"],"required_context":[]}],
      "process_constraints":{"os_backend":"linux","pledge_promises":promises,"unveil_paths":[{"path":format!("{root}/allowed"),"permissions":"r"},{"path":format!("{root}/out"),"permissions":"rwc"}],"lock_after_initialization":true},
      "data_constraints":{"input_schema":"schema.json","maximum_message_bytes":10,"canonical_encoding":"JCS"},
      "failure_policy":{"invalid_request":"reject","policy_violation":"reject","repeated_violation":"quarantine","internal_error":"abort"}
    })).unwrap();
    policy.process_constraints.os_backend = OsBackend::Linux;
    policy.network_policy = Some(NetworkPolicy {
        inbound: vec![],
        outbound: vec![EndpointRule {
            protocol: "tcp".into(),
            address: "127.0.0.1".into(),
            port: allowed,
        }],
        dns_enabled: false,
    });
    let backend = LinuxBackend;
    let mut s = StartupEnforcement::default();
    s.prepare(&backend, &policy).expect("prepare");
    s.listener_initialized = true;
    s.enforce_after_listener(&backend, &policy)
        .expect("enforce");
    let errno = |r: std::io::Result<()>| match r {
        Ok(()) => serde_json::json!("ok"),
        Err(e) => serde_json::json!(e.raw_os_error()),
    };
    let read_allowed = errno(std::fs::read(format!("{root}/allowed/a.txt")).map(|_| ()));
    let read_outside = errno(std::fs::read(format!("{root}/outside/secret.txt")).map(|_| ()));
    let write_allowed_dir = errno(std::fs::write(format!("{root}/allowed/new.txt"), b"x"));
    let create_out = errno(std::fs::write(format!("{root}/out/new.txt"), b"x"));
    let connect_allowed = errno(TcpStream::connect((Ipv4Addr::LOCALHOST, allowed)).map(|_| ()));
    let connect_denied = errno(TcpStream::connect((Ipv4Addr::LOCALHOST, denied)).map(|_| ()));
    let bind_new = errno(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map(|_| ()));
    let unix = errno(std::os::unix::net::UnixStream::connect("/nonexistent.sock").map(|_| ()));
    let exec = errno(std::process::Command::new("/bin/true").status().map(|_| ()));
    println!(
        "{}",
        serde_json::json!({
            "network_kernel_enforced": s.network_kernel_enforced,
            "read_allowed": read_allowed, "read_outside": read_outside,
            "write_allowed_dir": write_allowed_dir, "create_out": create_out,
            "connect_allowed": connect_allowed, "connect_denied": connect_denied,
            "bind_new": bind_new, "unix_socket": unix, "exec": exec
        })
    );
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux-only self-test");
    std::process::exit(2);
}
