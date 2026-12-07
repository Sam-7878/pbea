use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use serde::{Serialize, Deserialize};

#[derive(Serialize, Deserialize, Debug)]
struct QueryRequest {
    pub account_number: String,
    pub query_type: String,
    pub test_read_path: Option<String>,
}

#[derive(Serialize, Deserialize, Debug)]
struct TransferRequest {
    pub from_account: String,
    pub to_account: String,
    pub amount: u64,
    pub trigger_network_exploit: Option<bool>,
}

#[derive(Serialize, Deserialize, Debug)]
struct RelayRequest {
    pub kftc_request_payload: String,
    pub test_leak_path: Option<String>,
}

#[derive(Serialize, Deserialize, Debug)]
struct OrchestratorRequest {
    pub inquiry: Option<QueryRequest>,
    pub transfer: Option<TransferRequest>,
    pub relay: Option<RelayRequest>,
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
    std::path::PathBuf::from(bin_name)
}

fn handle_client(mut stream: TcpStream) {
    let mut buffer = [0; 8192];
    match stream.read(&mut buffer) {
        Ok(size) if size > 0 => {
            let received = &buffer[..size];
            println!("Orchestrator received request: {}", String::from_utf8_lossy(received).trim());
            
            let response = match serde_json::from_slice::<OrchestratorRequest>(received) {
                Ok(req) => {
                    if let Some(inquiry) = req.inquiry {
                        let bin_path = find_binary("query_worker");
                        let req_bytes = serde_json::to_vec(&inquiry).unwrap_or_default();
                        match Command::new(&bin_path).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn() {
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
                                                    message: format!("Failed to parse query_worker output: {}", e),
                                                })
                                        } else {
                                            VerificationResponse {
                                                valid: false,
                                                message: format!("query_worker exited with status {}", out.status),
                                            }
                                        }
                                    }
                                    Err(e) => VerificationResponse {
                                        valid: false,
                                        message: format!("Failed to read query_worker output: {}", e),
                                    }
                                }
                            }
                            Err(e) => VerificationResponse {
                                valid: false,
                                message: format!("Failed to spawn query_worker (path: {:?}): {}", bin_path, e),
                            }
                        }
                    } else if let Some(transfer) = req.transfer {
                        let bin_path = find_binary("transfer_executor");
                        let req_bytes = serde_json::to_vec(&transfer).unwrap_or_default();
                        match Command::new(&bin_path).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn() {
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
                                                    message: format!("Failed to parse transfer_executor output: {}", e),
                                                })
                                        } else {
                                            let term_msg = if !out.status.success() {
                                                #[cfg(unix)]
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
                                                message: format!("transfer_executor exited with status {}{}", out.status, term_msg),
                                            }
                                        }
                                    }
                                    Err(e) => VerificationResponse {
                                        valid: false,
                                        message: format!("Failed to read transfer_executor output: {}", e),
                                    }
                                }
                            }
                            Err(e) => VerificationResponse {
                                valid: false,
                                message: format!("Failed to spawn transfer_executor (path: {:?}): {}", bin_path, e),
                            }
                        }
                    } else if let Some(relay) = req.relay {
                        let bin_path = find_binary("kftc_gateway_relay");
                        let req_bytes = serde_json::to_vec(&relay).unwrap_or_default();
                        match Command::new(&bin_path).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn() {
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
                                                    message: format!("Failed to parse kftc_gateway_relay output: {}", e),
                                                })
                                        } else {
                                            VerificationResponse {
                                                valid: false,
                                                message: format!("kftc_gateway_relay exited with status {}", out.status),
                                            }
                                        }
                                    }
                                    Err(e) => VerificationResponse {
                                        valid: false,
                                        message: format!("Failed to read kftc_gateway_relay output: {}", e),
                                    }
                                }
                            }
                            Err(e) => VerificationResponse {
                                valid: false,
                                message: format!("Failed to spawn kftc_gateway_relay (path: {:?}): {}", bin_path, e),
                            }
                        }
                    } else {
                        VerificationResponse {
                            valid: false,
                            message: "Invalid request: neither inquiry, transfer nor relay provided".to_string(),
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
    let addr = "0.0.0.0:50052";
    let listener = TcpListener::bind(addr)?;
    println!("Open Banking API Orchestrator running on OpenBSD. Listening on {}...", addr);

    // Apply basic sandbox for the orchestrator itself if needed
    sandbox::apply_sandbox_compat();

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                handle_client(stream);
            }
            Err(e) => {
                eprintln!("Error accepting connection: {}", e);
            }
        }
    }
    Ok(())
}
