use std::io::{self, Read, Write};
use serde::{Serialize, Deserialize};
use hete_core::sandbox;
use std::path::Path;

#[derive(Serialize, Deserialize, Debug)]
struct ConsensusRequestData {
    pub leader_did: String,
    pub consensus_signature: String,
    pub test_read_path: Option<String>,
}

#[derive(Serialize, Deserialize, Debug)]
struct VerificationResponse {
    pub valid: bool,
    pub message: String,
}

fn main() -> io::Result<()> {
    // Apply sandbox based on the consensus verifier spec
    sandbox::apply_sandbox_by_name("consensus_verifier");

    // Read request from stdin
    let mut buffer = String::new();
    io::stdin().read_to_string(&mut buffer)?;

    let request = serde_json::from_str::<ConsensusRequestData>(&buffer);

    let response = match request {
        Ok(req) => {
            let mut read_success = true;
            let mut read_msg = String::new();

            // Try reading the requested path if provided (to test unveil restrictions)
            if let Some(ref path_str) = req.test_read_path {
                match std::fs::read_to_string(Path::new(path_str)) {
                    Ok(_) => {
                        read_msg = format!("Successfully read file at {}", path_str);
                    }
                    Err(e) => {
                        read_success = false;
                        read_msg = format!("Failed to read file at {}: {}", path_str, e);
                    }
                }
            }

            let sig_ok = !req.consensus_signature.is_empty();
            let leader_ok = req.leader_did.starts_with("did:roka:gcs:");

            VerificationResponse {
                valid: sig_ok && leader_ok && read_success,
                message: if !sig_ok || !leader_ok {
                    format!("CONSENSUS VIOLATION: leader_ok={}, sig_ok={}", leader_ok, sig_ok)
                } else if !read_success {
                    format!("UNVEIL ENFORCED: {}", read_msg)
                } else {
                    format!("Consensus verified successfully. {}", read_msg)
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
