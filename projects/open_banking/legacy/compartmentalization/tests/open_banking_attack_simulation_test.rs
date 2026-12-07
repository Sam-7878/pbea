use std::process::{Command, Stdio};
use std::io::Write;
use serde_json::json;

#[test]
fn test_query_worker_access_controls() {
    let bin_path = if std::path::Path::new("./target/debug/query_worker").exists() {
        "./target/debug/query_worker"
    } else if std::path::Path::new("../target/debug/query_worker").exists() {
        "../target/debug/query_worker"
    } else if std::path::Path::new("./target/release/query_worker").exists() {
        "./target/release/query_worker"
    } else {
        "query_worker"
    };

    // Scenario A: Normal account query (Valid)
    let payload_normal = json!({
        "account_number": "123-456-7890",
        "query_type": "balance"
    });
    let mut child = Command::new(bin_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("Failed to spawn query_worker");
    child.stdin.as_mut().unwrap().write_all(payload_normal.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let resp: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(resp["valid"].as_bool().unwrap(), "Expected valid query to succeed");

    // Scenario B: Read from forbidden path (Should fail/NotFound because not unveiled)
    let payload_forbidden = json!({
        "account_number": "123-456-7890",
        "query_type": "balance",
        "test_read_path": "/var/hete/ledger/secret.log"
    });
    let mut child = Command::new(bin_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn().unwrap();
    child.stdin.as_mut().unwrap().write_all(payload_forbidden.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let resp: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!resp["valid"].as_bool().unwrap());
    assert!(resp["message"].as_str().unwrap().contains("Failed to read file"));
}

#[test]
fn test_transfer_executor_limits_and_traps() {
    let bin_path = if std::path::Path::new("./target/debug/transfer_executor").exists() {
        "./target/debug/transfer_executor"
    } else if std::path::Path::new("../target/debug/transfer_executor").exists() {
        "../target/debug/transfer_executor"
    } else if std::path::Path::new("./target/release/transfer_executor").exists() {
        "./target/release/transfer_executor"
    } else {
        "transfer_executor"
    };

    // Scenario A: Normal transfer (Valid)
    let payload_normal = json!({
        "from_account": "111-222-333",
        "to_account": "444-555-666",
        "amount": 50000
    });
    let mut child = Command::new(bin_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn().unwrap();
    child.stdin.as_mut().unwrap().write_all(payload_normal.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let resp: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(resp["valid"].as_bool().unwrap());

    // Scenario B: Network exploit reverse shell simulation
    let payload_exploit = json!({
        "from_account": "111-222-333",
        "to_account": "444-555-666",
        "amount": 50000,
        "trigger_network_exploit": true
    });
    let mut child = Command::new(bin_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn().unwrap();
    child.stdin.as_mut().unwrap().write_all(payload_exploit.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();

    #[cfg(target_os = "openbsd")]
    {
        // On OpenBSD, the process MUST be aborted (SIGABRT) by the kernel for attempting network connection without inet pledge
        use std::os::unix::process::ExitStatusExt;
        assert!(!out.status.success());
        assert_eq!(out.status.signal(), Some(6)); // SIGABRT
        println!("[SUCCESS] OpenBSD kernel successfully aborted transfer_executor trying to establish TCP connection.");
    }
    #[cfg(not(target_os = "openbsd"))]
    {
        println!("[STUB MODE] Non-OpenBSD host. Process exited normally with status {}", out.status);
    }
}

#[test]
fn test_kftc_gateway_relay_null_lock_unveil() {
    let bin_path = if std::path::Path::new("./target/debug/kftc_gateway_relay").exists() {
        "./target/debug/kftc_gateway_relay"
    } else if std::path::Path::new("../target/debug/kftc_gateway_relay").exists() {
        "../target/debug/kftc_gateway_relay"
    } else if std::path::Path::new("./target/release/kftc_gateway_relay").exists() {
        "./target/release/kftc_gateway_relay"
    } else {
        "kftc_gateway_relay"
    };

    // Scenario A: Normal relay (Valid)
    let payload_normal = json!({
        "kftc_request_payload": "PAYLOAD_data_mTLS_1.3"
    });
    let mut child = Command::new(bin_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn().unwrap();
    child.stdin.as_mut().unwrap().write_all(payload_normal.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let resp: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(resp["valid"].as_bool().unwrap());

    // Scenario B: File leak attack on ledger path (/var/hete/ledger/tx.log)
    let payload_leak = json!({
        "kftc_request_payload": "PAYLOAD_data_mTLS_1.3",
        "test_leak_path": "/var/hete/ledger/tx.log"
    });
    let mut child = Command::new(bin_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn().unwrap();
    child.stdin.as_mut().unwrap().write_all(payload_leak.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let resp: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();

    #[cfg(target_os = "openbsd")]
    {
        // On OpenBSD, the file read MUST fail with ENOENT / PermissionDenied because the filesystem is hidden by unveil (Null Lock)
        assert!(!resp["valid"].as_bool().unwrap());
        assert!(resp["message"].as_str().unwrap().contains("Failed to read file"));
        println!("[SUCCESS] OpenBSD unveil (Null Lock) successfully masked the filesystem from kftc_gateway_relay.");
    }
    #[cfg(not(target_os = "openbsd"))]
    {
        // On non-OpenBSD stub mode
        assert!(!resp["valid"].as_bool().unwrap());
    }
}
