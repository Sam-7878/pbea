use std::io::{self, Read, Write};
use serde::{Serialize, Deserialize};
use hete_core::sandbox;

#[derive(Serialize, Deserialize, Debug)]
struct TransferRequest {
    pub from_account: String,
    pub to_account: String,
    pub amount: u64,
    pub trigger_network_exploit: Option<bool>,
}

#[derive(Serialize, Deserialize, Debug)]
struct VerificationResponse {
    pub valid: bool,
    pub message: String,
}

fn main() -> io::Result<()> {
    // Apply sandbox based on the transfer_executor spec (no network inet promise)
    sandbox::apply_sandbox_by_name("transfer_executor");

    // Read request from stdin
    let mut buffer = String::new();
    io::stdin().read_to_string(&mut buffer)?;

    let request = serde_json::from_str::<TransferRequest>(&buffer);

    let response = match request {
        Ok(req) => {
            // Defect Simulation: if trigger_network_exploit is true, attempt network connection to trigger SIGABRT on OpenBSD
            if req.trigger_network_exploit.unwrap_or(false) {
                eprintln!("[TRANSFER EXPLOIT SIMULATION] Attempting forbidden network connection to trigger pledge violation...");
                let _ = std::net::TcpStream::connect("127.0.0.1:9999");
            }

            let valid = !req.from_account.is_empty() && !req.to_account.is_empty() && req.amount > 0;

            VerificationResponse {
                valid,
                message: if !valid {
                    "Invalid transfer details".to_string()
                } else {
                    format!("Transfer of {} from {} to {} executed successfully", req.amount, req.from_account, req.to_account)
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
