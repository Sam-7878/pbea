//! Compile-once JSON Schema validator and single-parse strict JSON decoder.

use std::path::Path;

use anyhow::Context;
use jsonschema::Validator;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::kftc::OpenBankingRequest;

/// Default maximum incoming transition request size (64 KiB).
pub const MAX_MESSAGE_BYTES: usize = 65_536;
/// Default maximum allowed JSON nesting depth.
pub const MAX_JSON_DEPTH: usize = 16;
/// Hard safety ceiling on message bytes regardless of policy override.
pub const HARD_MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
/// Hard safety ceiling on JSON nesting depth regardless of policy override.
pub const HARD_MAX_JSON_DEPTH: usize = 64;

/// Request validation execution profile (Legacy per-request compile vs. Optimized compile-once).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionProfile {
    Legacy,
    Optimized,
}

/// Errors produced by `CompiledRequestValidator`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SchemaError {
    #[error("message size {0} exceeds maximum {MAX_MESSAGE_BYTES}")]
    MessageTooLarge(usize),
    #[error("malformed json: {0}")]
    JsonParse(String),
    #[error("json nesting depth {depth} exceeds maximum {max}")]
    NestingDepthExceeded { depth: usize, max: usize },
    #[error("schema violation: {0}")]
    SchemaViolation(String),
    #[error("deserialization error: {0}")]
    Deserialize(String),
}

/// Metadata hints extracted from a parsed JSON value when validation fails downstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHints {
    pub actor: String,
    pub operation: String,
    pub request_id: Option<String>,
}

impl ParsedHints {
    pub fn unknown() -> Self {
        Self {
            actor: "unknown".into(),
            operation: "unknown".into(),
            request_id: None,
        }
    }

    fn from_value(value: &Value) -> Self {
        Self {
            actor: value
                .get("actor")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned(),
            operation: value
                .get("operation")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned(),
            request_id: value
                .pointer("/context/request_id")
                .and_then(Value::as_str)
                .map(str::to_owned),
        }
    }
}

/// Computes maximum JSON nesting depth iteratively and fails fast if `max_depth` is exceeded.
pub fn check_nesting_depth(value: &Value, max_depth: usize) -> Result<usize, SchemaError> {
    let mut max_seen = 1usize;
    let mut stack = vec![(value, 1usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > max_seen {
            max_seen = depth;
        }
        if depth > max_depth {
            return Err(SchemaError::NestingDepthExceeded {
                depth,
                max: max_depth,
            });
        }
        match node {
            Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            Value::Object(map) => {
                for v in map.values() {
                    stack.push((v, depth + 1));
                }
            }
            _ => {}
        }
    }
    Ok(max_seen)
}

/// Pre-compiled Draft 2020-12 JSON Schema validator paired with single-parse decoding.
pub struct CompiledRequestValidator {
    validator: Validator,
    schema_value: Value,
    max_message_bytes: usize,
    max_json_depth: usize,
}

impl CompiledRequestValidator {
    /// Compiles the request JSON Schema once at engine startup.
    pub fn from_schema_str(schema_json: &str) -> Result<Self, String> {
        let schema_value: Value =
            serde_json::from_str(schema_json).map_err(|e| format!("invalid schema JSON: {e}"))?;
        let validator = jsonschema::validator_for(&schema_value)
            .map_err(|e| format!("failed to compile request schema: {e}"))?;
        Ok(Self {
            validator,
            schema_value,
            max_message_bytes: MAX_MESSAGE_BYTES,
            max_json_depth: MAX_JSON_DEPTH,
        })
    }

    /// Synchronizes size and nesting-depth bounds from policy `data_constraints`
    /// while clamping against hard safety ceilings.
    pub fn set_limits(&mut self, max_message_bytes: usize, max_json_depth: usize) {
        self.max_message_bytes = max_message_bytes.clamp(1, HARD_MAX_MESSAGE_BYTES);
        self.max_json_depth = max_json_depth.clamp(1, HARD_MAX_JSON_DEPTH);
    }

    /// Returns the active maximum message byte limit.
    pub fn max_message_bytes(&self) -> usize {
        self.max_message_bytes
    }

    /// Returns the active maximum JSON nesting depth limit.
    pub fn max_json_depth(&self) -> usize {
        self.max_json_depth
    }

    /// Reads and compiles the request JSON Schema from disk once at startup.
    pub fn from_schema_path(path: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read schema {}", path.display()))?;
        Self::from_schema_str(&raw).map_err(|e| anyhow::anyhow!(e))
    }

    /// Optimized fast-path: checks byte limit, performs a single strict JSON parse,
    /// verifies nesting depth, validates against the pre-compiled schema, and decodes.
    pub fn parse_and_validate(&self, raw: &[u8]) -> Result<OpenBankingRequest, SchemaError> {
        self.parse_and_validate_with_profile(raw, ExecutionProfile::Optimized)
            .map_err(|(err, _)| err)
    }

    /// Legacy comparison path: compiles the schema validator and re-parses JSON per request.
    pub fn parse_and_validate_legacy(&self, raw: &[u8]) -> Result<OpenBankingRequest, SchemaError> {
        self.parse_and_validate_with_profile(raw, ExecutionProfile::Legacy)
            .map_err(|(err, _)| err)
    }

    /// Validates and decodes according to `profile`, returning extracted `ParsedHints` on failure.
    pub fn parse_and_validate_with_profile(
        &self,
        raw: &[u8],
        profile: ExecutionProfile,
    ) -> Result<OpenBankingRequest, (SchemaError, ParsedHints)> {
        if raw.len() > self.max_message_bytes {
            return Err((
                SchemaError::MessageTooLarge(raw.len()),
                ParsedHints::unknown(),
            ));
        }
        let value = poa_protocol::strict_json::parse(raw).map_err(|e| {
            (
                SchemaError::JsonParse(e.to_string()),
                ParsedHints::unknown(),
            )
        })?;

        if let Err(err) = check_nesting_depth(&value, self.max_json_depth) {
            let hints = ParsedHints::from_value(&value);
            return Err((err, hints));
        }

        match profile {
            ExecutionProfile::Optimized => {
                if !self.validator.is_valid(&value) {
                    let hints = ParsedHints::from_value(&value);
                    let msg = self
                        .validator
                        .iter_errors(&value)
                        .next()
                        .map_or_else(|| "schema validation failed".to_owned(), |e| e.to_string());
                    return Err((SchemaError::SchemaViolation(msg), hints));
                }
                serde_json::from_value(value).map_err(|e| {
                    (
                        SchemaError::Deserialize(e.to_string()),
                        ParsedHints::unknown(),
                    )
                })
            }
            ExecutionProfile::Legacy => {
                let validator = match jsonschema::validator_for(&self.schema_value) {
                    Ok(v) => v,
                    Err(e) => {
                        return Err((
                            SchemaError::SchemaViolation(e.to_string()),
                            ParsedHints::from_value(&value),
                        ));
                    }
                };
                if let Some(err) = validator.iter_errors(&value).next() {
                    let hints = ParsedHints::from_value(&value);
                    return Err((SchemaError::SchemaViolation(err.to_string()), hints));
                }
                // Re-parse raw bytes to mirror legacy multi-parse pipeline cost.
                let value_again: Value = poa_protocol::strict_json::parse(raw).map_err(|e| {
                    (
                        SchemaError::JsonParse(e.to_string()),
                        ParsedHints::unknown(),
                    )
                })?;
                serde_json::from_value(value_again).map_err(|e| {
                    (
                        SchemaError::Deserialize(e.to_string()),
                        ParsedHints::unknown(),
                    )
                })
            }
        }
    }
}
