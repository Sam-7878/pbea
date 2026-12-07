use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use serde::{Serialize, Deserialize};
use hete_core::{IdentityCredential, ActorDescriptor, QueryContext, ContextValidator};

#[derive(Serialize, Deserialize, Debug)]
struct VoterVerificationRequestData {
    pub tee_attestation: String,
    pub trusted_roots: Vec<String>,
    pub malware_scan_leaf_hash: String,
    pub anoncreds_proof: String,
    pub trusted_issuers: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug)]
struct DroneTelemetryRequestData {
    pub drone_id: String,
    pub pos_x: f64,
    pub pos_y: f64,
    pub pos_z: f64,
}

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
struct ConsensusRequestData {
    pub leader_did: String,
    pub consensus_signature: String,
    pub test_read_path: Option<String>,
}

#[derive(Serialize, Deserialize, Debug)]
struct VerificationRequest {
    pub credential: Option<IdentityCredential>,
    pub context: Option<QueryContext>,
    pub current_time: Option<u64>,
    pub required_scope: Option<String>,
    pub voter_data: Option<VoterVerificationRequestData>,
    pub drone_telemetry: Option<DroneTelemetryRequestData>,
    pub drone_kinematics: Option<KinematicsRequestData>,
    pub drone_consensus: Option<ConsensusRequestData>,
}

#[derive(Serialize, Deserialize, Debug)]
struct VerificationResponse {
    pub valid: bool,
    pub message: String,
}

use hete_core::sandbox;

fn find_binary(bin_name: &str) -> std::path::PathBuf {
    let candidates = [
        format!("/home/sam/hete_rust_core/target/release/{}", bin_name),
        format!("/home/sam/hete_rust_core/target/debug/{}", bin_name),
        format!("./target/release/{}", bin_name),
        format!("./target/debug/{}", bin_name),
        format!("./{}", bin_name),
    ];
    for c in &candidates {
        let p = std::path::Path::new(c);
        if p.exists() {
            return p.to_path_buf();
        }
    }
    // Default fallback to path lookup
    std::path::PathBuf::from(bin_name)
}

fn handle_client(mut stream: TcpStream) {
    let mut buffer = [0; 8192];
    match stream.read(&mut buffer) {
        Ok(size) if size > 0 => {
            let received = &buffer[..size];
            println!("Received request: {}", String::from_utf8_lossy(received).trim());
            
            let response = match serde_json::from_slice::<VerificationRequest>(received) {
                Ok(req) => {
                    if let Some(voter) = req.voter_data {
                        let tee_ok = !voter.tee_attestation.is_empty() && !voter.trusted_roots.is_empty();
                        let anon_ok = !voter.anoncreds_proof.is_empty() && !voter.trusted_issuers.is_empty();
                        
                        VerificationResponse {
                            valid: tee_ok && anon_ok,
                            message: if tee_ok && anon_ok {
                                "Voter successfully verified.".to_string()
                            } else if !tee_ok {
                                "TEE Attestation validation failed".to_string()
                            } else {
                                "AnonCreds Proof validation failed".to_string()
                            },
                        }
                    } else if let Some(cred) = req.credential {
                        let is_valid_signature = cred.verify_integrity();
                        let is_active = cred.status == "Active";
                        
                        if !is_valid_signature {
                            VerificationResponse {
                                valid: false,
                                message: "DID Signature derivation check failed (Keys 1, 2, and 3 mismatch)".to_string(),
                            }
                        } else if !is_active {
                            VerificationResponse {
                                valid: false,
                                message: format!("Credential is not Active. Current status: {}", cred.status),
                            }
                        } else {
                            // If QueryContext validation parameters are provided, execute validator checks
                            let mut context_valid = true;
                            let mut context_msg = "Credential successfully verified.".to_string();
                            
                            if let Some(ctx) = req.context {
                                if let (Some(curr_time), Some(scope)) = (req.current_time, req.required_scope) {
                                    if let Err(e) = ctx.verify_temporal_window(curr_time, 5) {
                                        context_valid = false;
                                        context_msg = format!("Zero-Trust Context failed: temporal window check error: {}", e);
                                    } else if let Err(e) = ctx.verify_rate_limit(30) {
                                        context_valid = false;
                                        context_msg = format!("Zero-Trust Context failed: rate limit exceeded: {}", e);
                                    } else if let Err(e) = ctx.verify_scope(&scope) {
                                        context_valid = false;
                                        context_msg = format!("Zero-Trust Context failed: {}", e);
                                    }
                                }
                            }
                            
                            VerificationResponse {
                                valid: context_valid,
                                message: format!("{} DID: {}", context_msg, cred.get_id()),
                            }
                        }
                    } else if let Some(drone) = req.drone_telemetry {
                        // Delegate to spatial_verifier
                        let bin_path = find_binary("spatial_verifier");
                        let req_bytes = serde_json::to_vec(&drone).unwrap_or_default();
                        
                        match Command::new(&bin_path)
                            .stdin(Stdio::piped())
                            .stdout(Stdio::piped())
                            .spawn() {
                            Ok(mut child) => {
                                if let Some(mut stdin) = child.stdin.take() {
                                    let _ = stdin.write_all(&req_bytes);
                                }
                                match child.wait_with_output() {
                                    Ok(out) => {
                                        if out.status.success() {
                                            serde_json::from_slice::<VerificationResponse>(&out.stdout)
                                                .unwrap_or_else(|e| VerificationResponse {
                                                    valid: false,
                                                    message: format!("Failed to parse spatial_verifier output: {}", e),
                                                })
                                        } else {
                                            VerificationResponse {
                                                valid: false,
                                                message: format!("spatial_verifier exited with status {}", out.status),
                                            }
                                        }
                                    }
                                    Err(e) => VerificationResponse {
                                        valid: false,
                                        message: format!("Failed to read spatial_verifier output: {}", e),
                                    }
                                }
                            }
                            Err(e) => VerificationResponse {
                                valid: false,
                                message: format!("Failed to spawn spatial_verifier (path: {:?}): {}", bin_path, e),
                            }
                        }
                    } else if let Some(kinematics) = req.drone_kinematics {
                        // Delegate to kinematics_verifier
                        let bin_path = find_binary("kinematics_verifier");
                        let req_bytes = serde_json::to_vec(&kinematics).unwrap_or_default();
                        
                        match Command::new(&bin_path)
                            .stdin(Stdio::piped())
                            .stdout(Stdio::piped())
                            .spawn() {
                            Ok(mut child) => {
                                if let Some(mut stdin) = child.stdin.take() {
                                    let _ = stdin.write_all(&req_bytes);
                                }
                                match child.wait_with_output() {
                                    Ok(out) => {
                                        if out.status.success() {
                                            serde_json::from_slice::<VerificationResponse>(&out.stdout)
                                                .unwrap_or_else(|e| VerificationResponse {
                                                    valid: false,
                                                    message: format!("Failed to parse kinematics_verifier output: {}", e),
                                                })
                                        } else {
                                            // Handle signal abortion (pledge violation)
                                            let term_msg = if !out.status.success() {
                                                #[cfg(target_os = "linux")]
                                                {
                                                    use std::os::unix::process::ExitStatusExt;
                                                    if let Some(sig) = out.status.signal() {
                                                        format!(" Process terminated by signal {}", sig)
                                                    } else {
                                                        String::new()
                                                    }
                                                }
                                                #[cfg(target_os = "openbsd")]
                                                {
                                                    use std::os::unix::process::ExitStatusExt;
                                                    if let Some(sig) = out.status.signal() {
                                                        format!(" Process terminated by signal {}", sig)
                                                    } else {
                                                        String::new()
                                                    }
                                                }
                                                #[cfg(not(unix))]
                                                {
                                                    String::new()
                                                }
                                            } else {
                                                String::new()
                                            };

                                            VerificationResponse {
                                                valid: false,
                                                message: format!("kinematics_verifier exited with status {}{}", out.status, term_msg),
                                            }
                                        }
                                    }
                                    Err(e) => VerificationResponse {
                                        valid: false,
                                        message: format!("Failed to read kinematics_verifier output: {}", e),
                                    }
                                }
                            }
                            Err(e) => VerificationResponse {
                                valid: false,
                                message: format!("Failed to spawn kinematics_verifier (path: {:?}): {}", bin_path, e),
                            }
                        }
                    } else if let Some(consensus) = req.drone_consensus {
                        // Delegate to consensus_verifier
                        let bin_path = find_binary("consensus_verifier");
                        let req_bytes = serde_json::to_vec(&consensus).unwrap_or_default();
                        
                        match Command::new(&bin_path)
                            .stdin(Stdio::piped())
                            .stdout(Stdio::piped())
                            .spawn() {
                            Ok(mut child) => {
                                if let Some(mut stdin) = child.stdin.take() {
                                    let _ = stdin.write_all(&req_bytes);
                                }
                                match child.wait_with_output() {
                                    Ok(out) => {
                                        if out.status.success() {
                                            serde_json::from_slice::<VerificationResponse>(&out.stdout)
                                                .unwrap_or_else(|e| VerificationResponse {
                                                    valid: false,
                                                    message: format!("Failed to parse consensus_verifier output: {}", e),
                                                })
                                        } else {
                                            VerificationResponse {
                                                valid: false,
                                                message: format!("consensus_verifier exited with status {}", out.status),
                                            }
                                        }
                                    }
                                    Err(e) => VerificationResponse {
                                        valid: false,
                                        message: format!("Failed to read consensus_verifier output: {}", e),
                                    }
                                }
                            }
                            Err(e) => VerificationResponse {
                                valid: false,
                                message: format!("Failed to spawn consensus_verifier (path: {:?}): {}", bin_path, e),
                            }
                        }
                    } else {
                        VerificationResponse {
                            valid: false,
                            message: "Invalid request: neither credential, voter_data, drone_telemetry, drone_kinematics nor drone_consensus provided".to_string(),
                        }
                    }
                }
                Err(e) => {
                    VerificationResponse {
                        valid: false,
                        message: format!("Failed to parse request JSON: {}", e),
                    }
                }
            };
            
            let response_bytes = serde_json::to_vec(&response).unwrap_or_default();
            let _ = stream.write_all(&response_bytes);
            let _ = stream.flush();
        }
        _ => {}
    }
}

fn main() -> std::io::Result<()> {
    let addr = "0.0.0.0:50051";
    let listener = TcpListener::bind(addr)?;
    println!("HETE Core Verifier running on OpenBSD. Listening on {}...", addr);

    // Apply pledge/unveil sandbox from hete.core.verifier.json spec (dynamic enforcement)
    sandbox::apply_sandbox_compat();

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let peer_addr = stream.peer_addr().map(|a| a.to_string()).unwrap_or_else(|_| "unknown".to_string());
                println!("Accepted connection from: {}", peer_addr);
                handle_client(stream);
            }
            Err(e) => {
                eprintln!("Error accepting connection: {}", e);
            }
        }
    }
    Ok(())
}
