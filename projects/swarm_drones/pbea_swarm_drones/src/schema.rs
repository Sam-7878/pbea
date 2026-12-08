//! Compile-once JSON Schema validator and single-pass strict JSON parser
//! (enforcing payload byte ceiling, nesting depth ceiling, and duplicate-key rejection).

use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::domain::SwarmRequest;

pub type SwarmTransitionRequest = SwarmRequest;

pub const DEFAULT_MAX_BYTES: usize = 65_536;
pub const DEFAULT_MAX_DEPTH: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestPathProfile {
    /// Regression baseline: recompiles `jsonschema::Validator` on every request.
    Legacy,
    /// Production profile: compiles validator once at startup + single-pass strict parse.
    Optimized,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SchemaError {
    #[error("message size {actual} exceeds maximum {max_bytes}")]
    PayloadTooLarge { actual: usize, max_bytes: usize },
    #[error("malformed or duplicate-key JSON: {0}")]
    MalformedOrDuplicateJson(String),
    #[error("JSON nesting depth exceeds maximum {max_depth}")]
    MaxDepthExceeded { max_depth: usize },
    #[error("schema validation failed: {0}")]
    SchemaValidationFailed(String),
    #[error("request deserialization failed: {0}")]
    DeserializationFailed(String),
}

struct StrictDepthSeed {
    depth: usize,
    max_depth: usize,
}

impl<'de> DeserializeSeed<'de> for StrictDepthSeed {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictDepthSeed {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("strict JSON without duplicate keys or excessive nesting depth")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let next_depth = self.depth + 1;
        if next_depth > self.max_depth {
            return Err(de::Error::custom(format!(
                "JSON_DEPTH_EXCEEDED:{}",
                self.max_depth
            )));
        }
        let mut values = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictDepthSeed {
            depth: next_depth,
            max_depth: self.max_depth,
        })? {
            values.push(elem);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let next_depth = self.depth + 1;
        if next_depth > self.max_depth {
            return Err(de::Error::custom(format!(
                "JSON_DEPTH_EXCEEDED:{}",
                self.max_depth
            )));
        }
        let mut values = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(de::Error::custom(format!("duplicate JSON key: {key}")));
            }
            let val = map.next_value_seed(StrictDepthSeed {
                depth: next_depth,
                max_depth: self.max_depth,
            })?;
            values.insert(key, val);
        }
        Ok(Value::Object(values))
    }
}

fn parse_strict_with_depth(raw_bytes: &[u8], max_depth: usize) -> Result<Value, SchemaError> {
    let mut de = serde_json::Deserializer::from_slice(raw_bytes);
    let seed = StrictDepthSeed {
        depth: 0,
        max_depth,
    };
    let val = seed.deserialize(&mut de).map_err(|e| {
        let msg = e.to_string();
        if msg.contains("JSON_DEPTH_EXCEEDED:") {
            SchemaError::MaxDepthExceeded { max_depth }
        } else {
            SchemaError::MalformedOrDuplicateJson(msg)
        }
    })?;
    de.end()
        .map_err(|e| SchemaError::MalformedOrDuplicateJson(e.to_string()))?;
    Ok(val)
}

pub struct CompiledSwarmSchema {
    pub max_bytes: usize,
    pub max_depth: usize,
    schema_json: Value,
    validator: jsonschema::Validator,
}

impl CompiledSwarmSchema {
    pub fn compile_once(schema_json: &Value) -> Result<Self, String> {
        Self::compile_once_with_limits(schema_json, DEFAULT_MAX_BYTES, DEFAULT_MAX_DEPTH)
    }

    pub fn compile_once_with_limits(
        schema_json: &Value,
        max_bytes: usize,
        max_depth: usize,
    ) -> Result<Self, String> {
        let validator = jsonschema::validator_for(schema_json)
            .map_err(|e| format!("failed to compile request schema: {e}"))?;
        Ok(Self {
            max_bytes,
            max_depth,
            schema_json: schema_json.clone(),
            validator,
        })
    }

    /// Size check -> single-pass strict parse (duplicate-key + depth) -> compiled schema validate -> deserialize.
    pub fn parse_and_validate(
        &self,
        raw_bytes: &[u8],
    ) -> Result<SwarmTransitionRequest, SchemaError> {
        self.parse_and_validate_with_profile(raw_bytes, RequestPathProfile::Optimized)
    }

    pub fn parse_and_validate_with_profile(
        &self,
        raw_bytes: &[u8],
        profile: RequestPathProfile,
    ) -> Result<SwarmTransitionRequest, SchemaError> {
        if raw_bytes.len() > self.max_bytes {
            return Err(SchemaError::PayloadTooLarge {
                actual: raw_bytes.len(),
                max_bytes: self.max_bytes,
            });
        }

        let value = parse_strict_with_depth(raw_bytes, self.max_depth)?;

        match profile {
            RequestPathProfile::Optimized => {
                if let Err(err) = self.validator.validate(&value) {
                    return Err(SchemaError::SchemaValidationFailed(err.to_string()));
                }
            }
            RequestPathProfile::Legacy => {
                let fresh = jsonschema::validator_for(&self.schema_json)
                    .map_err(|e| SchemaError::SchemaValidationFailed(e.to_string()))?;
                if let Err(err) = fresh.validate(&value) {
                    return Err(SchemaError::SchemaValidationFailed(err.to_string()));
                }
            }
        }

        serde_json::from_value(value).map_err(|e| SchemaError::DeserializationFailed(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;

    fn load_schema_value() -> Value {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .map(Path::to_path_buf)
            .unwrap();
        let path = root
            .join("projects/swarm_drones/resources/schemas/swarm-drones-transition-request.json");
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn rejects_duplicates_depth_oversize_and_matches_legacy() {
        let schema_val = load_schema_value();
        let compiled = CompiledSwarmSchema::compile_once_with_limits(&schema_val, 4096, 8).unwrap();

        let valid = serde_json::json!({
            "actor": "drone-facade",
            "asset": "ROK-01",
            "operation": "check_spatial",
            "context": {
                "request_id": "req-1",
                "expiry": 2000000000u64,
                "policy_digest": format!("sha256:{}", "a".repeat(64)),
                "api_scope": "recon_inquiry",
                "request_timestamp": 1719662000u64,
                "rate_limit_counter": 1
            },
            "payload": {
                "position_x": 100,
                "position_y": 100,
                "position_z": 50
            }
        });
        let valid_bytes = serde_json::to_vec(&valid).unwrap();
        let dup_bytes = br#"{"actor":"drone-facade","actor":"evil","asset":"x","operation":"check_spatial","context":{"request_id":"1","expiry":1,"policy_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","api_scope":"recon_inquiry","request_timestamp":1,"rate_limit_counter":1},"payload":{}}"#;
        let deep_bytes = br#"[[[[[[[[[1]]]]]]]]]"#;
        let trailing_bytes = [valid_bytes.as_slice(), b" {}"].concat();
        let oversized = vec![b' '; 5000];

        assert_eq!(
            compiled.parse_and_validate(&valid_bytes),
            compiled.parse_and_validate_with_profile(&valid_bytes, RequestPathProfile::Legacy)
        );
        assert!(matches!(
            compiled.parse_and_validate(dup_bytes),
            Err(SchemaError::MalformedOrDuplicateJson(_))
        ));
        assert!(matches!(
            compiled.parse_and_validate(deep_bytes),
            Err(SchemaError::MaxDepthExceeded { max_depth: 8 })
        ));
        assert!(matches!(
            compiled.parse_and_validate(&trailing_bytes),
            Err(SchemaError::MalformedOrDuplicateJson(_))
        ));
        assert!(matches!(
            compiled.parse_and_validate(&oversized),
            Err(SchemaError::PayloadTooLarge { .. })
        ));
    }
}
