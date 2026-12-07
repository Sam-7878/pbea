use std::io::{self, Read, Write};
use serde::{Serialize, Deserialize};
use hete_core::sandbox;

#[derive(Serialize, Deserialize, Debug)]
struct DroneTelemetryRequestData {
    pub drone_id: String,
    pub pos_x: f64,
    pub pos_y: f64,
    pub pos_z: f64,
}

#[derive(Serialize, Deserialize, Debug)]
struct VerificationResponse {
    pub valid: bool,
    pub message: String,
}

fn main() -> io::Result<()> {
    // Apply sandbox based on the spatial verifier spec
    sandbox::apply_sandbox_by_name("spatial_verifier");

    // Read request from stdin
    let mut buffer = String::new();
    io::stdin().read_to_string(&mut buffer)?;

    let response = match serde_json::from_str::<DroneTelemetryRequestData>(&buffer) {
        Ok(drone) => {
            let is_nfz = drone.pos_x >= 400.0 && drone.pos_x <= 600.0 && drone.pos_y >= 400.0 && drone.pos_y <= 600.0;
            let is_out_of_bounds = drone.pos_x < 0.0 || drone.pos_x > 1000.0 || drone.pos_y < 0.0 || drone.pos_y > 1000.0 || drone.pos_z < 0.0 || drone.pos_z > 500.0;

            VerificationResponse {
                valid: !is_nfz && !is_out_of_bounds,
                message: if is_nfz {
                    format!("NFZ VIOLATION: Drone {} is in No-Fly Zone", drone.drone_id)
                } else if is_out_of_bounds {
                    format!("OOB VIOLATION: Drone {} is Out of Bounds", drone.drone_id)
                } else {
                    "Spatial telemetry verified successfully".to_string()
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
