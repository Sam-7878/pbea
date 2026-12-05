//! Task 207 T-fuzz: the worker's request path before dispatch (strict JSON, then the schema the worker
//! loads with --schema). Any panic, abort, or hang is a finding.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static VALIDATOR: OnceLock<jsonschema::Validator> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let v = VALIDATOR.get_or_init(|| {
        let s: serde_json::Value =
            serde_json::from_str(include_str!("../../../../protocol/schema/poa-protocol-v1.schema.json")).unwrap();
        jsonschema::validator_for(&s).unwrap()
    });
    if let Ok(value) = poa_protocol::strict_json::parse(data) {
        let _ = v.is_valid(&value);
    }
});
