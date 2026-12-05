//! Task 207 T-fuzz: policy path (strict JSON, schema and semantic validation, digest).
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static SCHEMA: OnceLock<serde_json::Value> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let schema = SCHEMA.get_or_init(|| {
        serde_json::from_str(include_str!("../../../../protocol/schema/poa-protocol-v1.schema.json")).unwrap()
    });
    if let Ok(value) = poa_protocol::strict_json::parse(data) {
        if let Ok(spec) = poa_protocol::validate_value(&value, schema) {
            let _ = poa_protocol::policy_digest(&spec);
        }
    }
});
