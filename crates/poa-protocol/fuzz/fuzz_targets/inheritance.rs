//! Task 207 T-fuzz: inheritance resolution over up to three policies given as a JSON array.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static SCHEMA: OnceLock<serde_json::Value> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let schema = SCHEMA.get_or_init(|| {
        serde_json::from_str(include_str!("../../../../protocol/schema/poa-protocol-v1.schema.json")).unwrap()
    });
    let Ok(serde_json::Value::Array(items)) = poa_protocol::strict_json::parse(data) else { return };
    let specs: Vec<_> = items.iter().take(3).filter_map(|v| poa_protocol::validate_value(v, schema).ok()).collect();
    if specs.is_empty() {
        return;
    }
    let ids: Vec<String> = specs.iter().map(|s| s.protocol_id.clone()).collect();
    let repo = poa_protocol::PolicyRepository::new(specs);
    for id in ids {
        if let Ok(r) = repo.resolve(&id) {
            let _ = poa_protocol::policy_digest(&r.policy);
        }
    }
});
