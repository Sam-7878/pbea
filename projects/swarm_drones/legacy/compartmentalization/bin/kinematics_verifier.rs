use std::io::{self, Read, Write};
use serde::{Serialize, Deserialize};
use hete_core::sandbox;

#[derive(Serialize, Deserialize, Debug)]
struct KinematicsRequestData {
    pub drone_id: String,
    pub pitch: f64,
    pub roll: f64,
    pub yaw: f64,
    pub acceleration: f64,
    pub trigger_network_exploit: Option<bool>,
}

#[derive(Serialize, Deserialize, Debug)]
struct VerificationResponse {
    pub valid: bool,
    pub message: String,
}

fn main() -> io::Result<()> {
    // Apply sandbox based on the kinematics verifier spec (strips inet promise)
    sandbox::apply_sandbox_by_name("kinematics_verifier");

    // Read request from stdin
    let mut buffer = String::new();
    io::stdin().read_to_string(&mut buffer)?;

    let request = serde_json::from_str::<KinematicsRequestData>(&buffer);

    let response = match request {
        Ok(req) => {
            // Defect Simulation: if trigger_network_exploit is true, attempt network connection to trigger SIGABRT on OpenBSD
            if req.trigger_network_exploit.unwrap_or(false) {
                println!("[KINEMATICS EXPLOIT SIMULATION] Attempting forbidden network connection to trigger pledge violation...");
                let _ = std::net::TcpStream::connect("127.0.0.1:9999");
            }

            let pitch_ok = req.pitch.abs() <= 45.0;
            let roll_ok = req.roll.abs() <= 45.0;
            let yaw_ok = req.yaw >= 0.0 && req.yaw <= 360.0;
            let acc_ok = req.acceleration <= 20.0;

            let valid = pitch_ok && roll_ok && yaw_ok && acc_ok;

            VerificationResponse {
                valid,
                message: if !valid {
                    format!("KINEMATICS VIOLATION: pitch_ok={}, roll_ok={}, yaw_ok={}, acc_ok={}", pitch_ok, roll_ok, yaw_ok, acc_ok)
                } else {
                    "Kinematics parameters verified successfully".to_string()
                },
            }
        }
        Err(e) => {
            VerificationResponse {
                valid: false,
                message: format!("Failed to parse request JSON: {}", e),
            }
        }
    };

    let resp_bytes = serde_json::to_vec(&response)?;
    io::stdout().write_all(&resp_bytes)?;
    io::stdout().flush()?;

    Ok(())
}
