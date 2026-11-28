use poa_protocol::{DeploymentMode, OsBackend, ProtocolSpec};
use poa_sandbox::{
    EnforcementError, NoOpDevelopmentBackend, ProcessConstraintBackend, StartupEnforcement,
};

fn policy(mode: DeploymentMode) -> ProtocolSpec {
    serde_json::from_value(serde_json::json!({
      "$schema":"https://schema.hete.io/poa/v1.json","protocol_id":"test","version":"1.0.0","mode": match mode { DeploymentMode::Development => "development", DeploymentMode::Production => "production" },
      "operations":[{"name":"op","allowed_actors":["a"],"required_context":[]}],
      "process_constraints":{"os_backend":"noop","pledge_promises":[],"unveil_paths":[],"lock_after_initialization":true},
      "data_constraints":{"input_schema":"schema.json","maximum_message_bytes":10,"canonical_encoding":"JCS"},
      "failure_policy":{"invalid_request":"reject","policy_violation":"reject","repeated_violation":"quarantine","internal_error":"abort"}
    })).unwrap()
}

#[test]
fn sbox_001_development_noop_is_explicit() {
    let mut state = StartupEnforcement::default();
    state
        .prepare(
            &NoOpDevelopmentBackend,
            &policy(DeploymentMode::Development),
        )
        .unwrap();
    state.listener_initialized = true;
    state
        .enforce_after_listener(
            &NoOpDevelopmentBackend,
            &policy(DeploymentMode::Development),
        )
        .unwrap();
    assert!(state.business_loop_entered);
}

#[test]
fn sbox_007_requires_listener_first() {
    let mut state = StartupEnforcement::default();
    state
        .prepare(
            &NoOpDevelopmentBackend,
            &policy(DeploymentMode::Development),
        )
        .unwrap();
    assert!(
        state
            .enforce_after_listener(
                &NoOpDevelopmentBackend,
                &policy(DeploymentMode::Development)
            )
            .is_err()
    );
    assert!(!state.business_loop_entered);
}

#[test]
fn production_noop_fails_before_business_loop() {
    let mut state = StartupEnforcement::default();
    assert!(matches!(
        state.prepare(&NoOpDevelopmentBackend, &policy(DeploymentMode::Production)),
        Err(EnforcementError::InvalidPolicy(_))
    ));
    assert!(!state.business_loop_entered);
}

#[test]
fn resources_must_be_prepared_before_listener_enforcement() {
    let mut state = StartupEnforcement {
        listener_initialized: true,
        ..Default::default()
    };
    assert!(
        state
            .enforce_after_listener(
                &NoOpDevelopmentBackend,
                &policy(DeploymentMode::Development)
            )
            .is_err()
    );
    assert!(!state.business_loop_entered);
}

#[test]
fn linux_backend_rejects_non_linux_or_unlocked_policy() {
    let mut p = policy(DeploymentMode::Production);
    assert!(poa_sandbox::LinuxBackend.validate_policy(&p).is_err());
    p.process_constraints.os_backend = OsBackend::Linux;
    p.process_constraints.lock_after_initialization = false;
    assert!(poa_sandbox::LinuxBackend.validate_policy(&p).is_err());
}

/// Real kernel enforcement, observed in a separate child process.
#[cfg(target_os = "linux")]
#[test]
fn linux_backend_enforces_paths_ports_and_promise_classes() {
    use std::net::{Ipv4Addr, TcpListener};
    let dir = std::env::temp_dir().join(format!("pbea-linux-selftest-{}", std::process::id()));
    for sub in ["allowed", "outside", "out"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::fs::write(dir.join("allowed/a.txt"), b"a").unwrap();
    std::fs::write(dir.join("outside/secret.txt"), b"s").unwrap();
    let allowed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let denied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let run = |promises: &[&str]| -> serde_json::Value {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_linux_sandbox_selftest"))
            .arg(&dir)
            .arg(allowed.local_addr().unwrap().port().to_string())
            .arg(denied.local_addr().unwrap().port().to_string())
            .args(promises)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let eacces = serde_json::json!(13);
    let eperm = serde_json::json!(1);
    let r = run(&["stdio", "rpath", "wpath", "cpath", "inet"]);
    assert_eq!(r["network_kernel_enforced"], true);
    assert_eq!(r["read_allowed"], "ok");
    assert_eq!(r["read_outside"], eacces);
    assert_eq!(r["write_allowed_dir"], eacces);
    assert_eq!(r["create_out"], "ok");
    assert_eq!(r["connect_allowed"], "ok");
    assert_eq!(r["connect_denied"], eacces);
    assert_eq!(r["unix_socket"], eperm);
    assert_ne!(r["exec"], "ok");
    // Without inet the socket itself is refused by seccomp; without rpath the
    // unveiled directory is no longer readable.
    let r = run(&["stdio", "wpath", "cpath"]);
    assert_eq!(r["connect_allowed"], eperm);
    assert_eq!(r["read_allowed"], eacces);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn policy_cannot_change_between_prepare_and_install() {
    let mut startup = StartupEnforcement::default();
    let first = policy(DeploymentMode::Development);
    startup.prepare(&NoOpDevelopmentBackend, &first).unwrap();
    startup.listener_initialized = true;
    let mut second = first.clone();
    second.version = "2.0.0".into();
    assert!(
        startup
            .enforce_after_listener(&NoOpDevelopmentBackend, &second)
            .is_err()
    );
    assert!(!startup.business_loop_entered);
    assert!(!startup.filesystem_applied);
}
