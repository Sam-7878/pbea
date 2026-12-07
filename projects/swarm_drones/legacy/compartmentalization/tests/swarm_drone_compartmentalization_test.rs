use std::process::{Command, Stdio};
use std::io::Write;
use serde_json::json;

#[test]
fn test_spatial_verifier_boundaries() {
    let bin_path = if std::path::Path::new("./target/debug/spatial_verifier").exists() {
        "./target/debug/spatial_verifier"
    } else if std::path::Path::new("../target/debug/spatial_verifier").exists() {
        "../target/debug/spatial_verifier"
    } else if std::path::Path::new("./target/release/spatial_verifier").exists() {
        "./target/release/spatial_verifier"
    } else {
        "spatial_verifier"
    };

    // Scenario A: Normal flight coordinates (100, 100, 50)
    let payload_normal = json!({
        "drone_id": "ROK-DRONE-001",
        "pos_x": 100.0,
        "pos_y": 100.0,
        "pos_z": 50.0
    });
    let mut child = Command::new(bin_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("Failed to spawn spatial_verifier");
    child.stdin.as_mut().unwrap().write_all(payload_normal.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let resp: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(resp["valid"].as_bool().unwrap(), "Expected normal coordinates to be valid");

    // Scenario B: NFZ violation (500, 500, 100)
    let payload_nfz = json!({
        "drone_id": "ROK-DRONE-002",
        "pos_x": 500.0,
        "pos_y": 500.0,
        "pos_z": 100.0
    });
    let mut child = Command::new(bin_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn().unwrap();
    child.stdin.as_mut().unwrap().write_all(payload_nfz.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let resp: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!resp["valid"].as_bool().unwrap());
    assert!(resp["message"].as_str().unwrap().contains("NFZ VIOLATION"));
}

#[test]
fn test_kinematics_verifier_limits() {
    let bin_path = if std::path::Path::new("./target/debug/kinematics_verifier").exists() {
        "./target/debug/kinematics_verifier"
    } else if std::path::Path::new("../target/debug/kinematics_verifier").exists() {
        "../target/debug/kinematics_verifier"
    } else if std::path::Path::new("./target/release/kinematics_verifier").exists() {
        "./target/release/kinematics_verifier"
    } else {
        "kinematics_verifier"
    };

    // Scenario A: Normal kinematics (pitch: 10, roll: 10, yaw: 180, acc: 5)
    let payload_normal = json!({
        "drone_id": "ROK-DRONE-001",
        "pitch": 10.0,
        "roll": 10.0,
        "yaw": 180.0,
        "acceleration": 5.0
    });
    let mut child = Command::new(bin_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn().unwrap();
    child.stdin.as_mut().unwrap().write_all(payload_normal.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let resp: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(resp["valid"].as_bool().unwrap());

    // Scenario B: Kinematics violation (pitch: 50 > 45)
    let payload_violation = json!({
        "drone_id": "ROK-DRONE-001",
        "pitch": 50.0,
        "roll": 10.0,
        "yaw": 180.0,
        "acceleration": 5.0
    });
    let mut child = Command::new(bin_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn().unwrap();
    child.stdin.as_mut().unwrap().write_all(payload_violation.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let resp: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!resp["valid"].as_bool().unwrap());
}

#[test]
fn test_kinematics_network_violation_trap() {
    let bin_path = if std::path::Path::new("./target/debug/kinematics_verifier").exists() {
        "./target/debug/kinematics_verifier"
    } else if std::path::Path::new("../target/debug/kinematics_verifier").exists() {
        "../target/debug/kinematics_verifier"
    } else if std::path::Path::new("./target/release/kinematics_verifier").exists() {
        "./target/release/kinematics_verifier"
    } else {
        "kinematics_verifier"
    };

    let payload = json!({
        "drone_id": "ROK-DRONE-001",
        "pitch": 10.0,
        "roll": 10.0,
        "yaw": 180.0,
        "acceleration": 5.0,
        "trigger_network_exploit": true
    });

    let mut child = Command::new(bin_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn().unwrap();
    child.stdin.as_mut().unwrap().write_all(payload.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();

    #[cfg(target_os = "openbsd")]
    {
        // On OpenBSD, the process MUST be killed by the kernel (pledge SIGABRT)
        use std::os::unix::process::ExitStatusExt;
        assert!(!out.status.success());
        assert_eq!(out.status.signal(), Some(6)); // SIGABRT is signal 6
        println!("[SUCCESS] OpenBSD kernel successfully killed the kinematics process due to pledge network violation.");
    }
    #[cfg(not(target_os = "openbsd"))]
    {
        // On non-OpenBSD, stub mode is active, so it should exit normally
        println!("[STUB MODE] Non-OpenBSD host. Process exited normally with status {}", out.status);
    }
}
