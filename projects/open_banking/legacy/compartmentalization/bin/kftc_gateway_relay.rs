use std::io::{self, Read, Write};
use serde::{Serialize, Deserialize};
use hete_core::sandbox;
use std::path::Path;

#[derive(Serialize, Deserialize, Debug)]
struct RelayRequest {
    pub kftc_request_payload: String,
    pub test_leak_path: Option<String>,
}

#[derive(Serialize, Deserialize, Debug)]
struct VerificationResponse {
    pub valid: bool,
    pub message: String,
}

fn main() -> io::Result<()> {
    // Apply sandbox based on the kftc_gateway_relay spec (Null Lock unveil)
    sandbox::apply_sandbox_by_name("kftc_gateway_relay");

    // Read request from stdin
    let mut buffer = String::new();
    io::stdin().read_to_string(&mut buffer)?;

    let request = serde_json::from_str::<RelayRequest>(&buffer);

    let response = match request {
        Ok(req) => {
            let mut read_success = true;
            let mut read_msg = String::new();

            if let Some(ref path_str) = req.test_leak_path {
                match std::fs::read_to_string(Path::new(path_str)) {
                    Ok(_) => {
                        read_msg = format!("Successfully leaked file at {}", path_str);
                    }
                    Err(e) => {
                        read_success = false;
                        read_msg = format!("Failed to read file at {}: {}", path_str, e);
                    }
                }
            }

            let valid = !req.kftc_request_payload.is_empty() && read_success;

            VerificationResponse {
                valid,
                message: if !valid {
                    format!("RELAY VIOLATION: {}", read_msg)
                } else {
                    format!("Gateway request relayed successfully. {}", read_msg)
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
