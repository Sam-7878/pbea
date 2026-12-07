use std::io::{self, Read, Write};
use serde::{Serialize, Deserialize};
use hete_core::sandbox;
use std::path::Path;

#[derive(Serialize, Deserialize, Debug)]
struct QueryRequest {
    pub account_number: String,
    pub query_type: String, // "balance" or "history"
    pub test_read_path: Option<String>,
}

#[derive(Serialize, Deserialize, Debug)]
struct VerificationResponse {
    pub valid: bool,
    pub message: String,
}

fn main() -> io::Result<()> {
    // Apply sandbox based on the query_worker spec
    sandbox::apply_sandbox_by_name("query_worker");

    // Read request from stdin
    let mut buffer = String::new();
    io::stdin().read_to_string(&mut buffer)?;

    let request = serde_json::from_str::<QueryRequest>(&buffer);

    let response = match request {
        Ok(req) => {
            let mut read_success = true;
            let mut read_msg = String::new();

            if let Some(ref path_str) = req.test_read_path {
                match std::fs::read_to_string(Path::new(path_str)) {
                    Ok(content) => {
                        read_msg = format!("Successfully read file: {}", content);
                    }
                    Err(e) => {
                        read_success = false;
                        read_msg = format!("Failed to read file: {}", e);
                    }
                }
            }

            let valid = !req.account_number.is_empty() && read_success;

            VerificationResponse {
                valid,
                message: if !valid {
                    format!("QUERY VIOLATION: {}", read_msg)
                } else {
                    format!("Account inquiry verified successfully. {}", read_msg)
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
