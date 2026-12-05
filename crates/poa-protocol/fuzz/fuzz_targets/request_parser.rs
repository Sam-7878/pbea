//! Task 207 T-fuzz: the worker's request path before dispatch, in the order of
//! `Worker::handle` / `dispatch` (crates/poa-verifier-example/src/p205.rs):
//! serde_json parse and field lookup, message-size limit, nesting-depth limit,
//! request schema (protocol/schemas/pbea205-request.json, the `input_schema` of
//! the test policies), typed `Request205` deserialization (also without the schema,
//! as in the access-only modes B0/B2). The strict JSON parser used for policy files
//! is exercised on the same input. Any panic, abort, or hang is a finding.
#![no_main]
use libfuzzer_sys::fuzz_target;
use poa_verifier_example::p205::Request205;
use serde_json::Value;
use std::sync::OnceLock;

// data_constraints of the test policies (projects/pbea/evaluation/p205/common.py)
const MAX_BYTES: usize = 65536;
const MAX_DEPTH: usize = 24;
static VALIDATOR: OnceLock<jsonschema::Validator> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let v = VALIDATOR.get_or_init(|| {
        let s: Value =
            serde_json::from_str(include_str!("../../../../protocol/schemas/pbea205-request.json")).unwrap();
        jsonschema::validator_for(&s).unwrap()
    });
    let _ = poa_protocol::strict_json::parse(data);
    let Ok(value) = serde_json::from_slice::<Value>(data) else { return };
    let _ = value.get("actor").and_then(Value::as_str);
    let _ = value.get("operation").and_then(Value::as_str);
    let _ = value.pointer("/context/request_id").and_then(Value::as_str);
    let _ = serde_json::from_value::<Request205>(value.clone());
    if data.len() > MAX_BYTES || poa_verifier_example::nesting_depth_pub(&value) > MAX_DEPTH {
        return;
    }
    if v.iter_errors(&value).next().map(|e| e.to_string()).is_some() {
        return;
    }
    let _ = serde_json::from_value::<Request205>(value);
});
