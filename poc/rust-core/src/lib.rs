//! Candidate-only, pure bounded projection. No network, identity, or authorization.
//! Production use requires the existing trusted native identity gates before and
//! after retrieval; this module cannot authorize or execute any operation.
#![forbid(unsafe_code)]
use projection::{Field, Scalar};
use serde_json::Value;
pub mod adapter;
pub mod audit;
pub mod catalog;
pub mod confirmation;
pub mod error_contract;
pub mod gateway;
pub mod http_gateway;
pub mod native_channel;
pub mod projection;
pub mod session_ledger;

pub const MAX_RESPONSE_BYTES: usize = 262_144;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Version,
    SystemInfo,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProjectionError {
    ResponseTooLarge,
    InvalidResponse,
}

/// Only allowlisted scalar fields may leave the projection boundary.
/// Errors deliberately carry no upstream contents.
pub fn project(op: Operation, bytes: &[u8]) -> Result<Value, ProjectionError> {
    let value = projection::parse(bytes)?;
    let data = value.get("data").ok_or(ProjectionError::InvalidResponse)?;
    let fields: &[Field] = match op {
        Operation::Version => &[Field {
            name: "software_version",
            kind: Scalar::Version,
            required: true,
        }],
        Operation::SystemInfo => &[Field {
            name: "is_dark_site",
            kind: Scalar::BinaryFlag,
            required: true,
        }],
    };
    projection::project_object(data, fields)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn allowlisted_fields_only() {
        assert_eq!(
            project(
                Operation::Version,
                br#"{"data":{"software_version":"7.0.0-rc1","unrelated":"fixture"}}"#
            ),
            Ok(json!({"software_version":"7.0.0-rc1"}))
        );
        assert_eq!(
            project(
                Operation::SystemInfo,
                br#"{"data":{"is_dark_site":1,"unrelated":"fixture"}}"#
            ),
            Ok(json!({"is_dark_site":true}))
        );
        assert_eq!(
            project(Operation::SystemInfo, br#"{"data":{"is_dark_site":0.0}}"#),
            Ok(json!({"is_dark_site":false}))
        );
    }
    #[test]
    fn rejects_malformed_and_wrong_types() {
        for input in [
            "null",
            "{}",
            "{",
            r#"{"data":[]}"#,
            r#"{"data":{"software_version":7}}"#,
            r#"{"data":{"software_version":"7/evil"}}"#,
            r#"{"data":{"software_version":"7.0\n"}}"#,
            r#"{"data":{"software_version":"版本"}}"#,
        ] {
            assert_eq!(
                project(Operation::Version, input.as_bytes()),
                Err(ProjectionError::InvalidResponse)
            );
        }
        for input in [
            r#"{"data":{"is_dark_site":true}}"#,
            r#"{"data":{"is_dark_site":"1"}}"#,
            r#"{"data":{"is_dark_site":2}}"#,
            r#"{"data":{"is_dark_site":0.5}}"#,
        ] {
            assert_eq!(
                project(Operation::SystemInfo, input.as_bytes()),
                Err(ProjectionError::InvalidResponse)
            );
        }
    }
    #[test]
    fn exact_byte_limit_and_version_limit() {
        let mut input = br#"{"data":{"is_dark_site":1}}"#.to_vec();
        input.resize(MAX_RESPONSE_BYTES, b' ');
        assert_eq!(
            project(Operation::SystemInfo, &input),
            Ok(json!({"is_dark_site":true}))
        );
        input.push(b' ');
        assert_eq!(
            project(Operation::SystemInfo, &input),
            Err(ProjectionError::ResponseTooLarge)
        );
        for n in [96, 97] {
            let v = "7".repeat(n);
            let bytes = json!({"data":{"software_version":v}}).to_string();
            assert_eq!(
                project(Operation::Version, bytes.as_bytes()).is_ok(),
                n == 96
            );
        }
    }
    #[test]
    fn invalid_utf8_and_deep_json_fail_without_upstream_data() {
        assert_eq!(
            project(Operation::Version, &[0xff]),
            Err(ProjectionError::InvalidResponse)
        );
        let deep = format!(
            "{{\"data\":{{\"is_dark_site\":1,\"extra\":{}0{}}}}}",
            "[".repeat(200),
            "]".repeat(200)
        );
        assert_eq!(
            project(Operation::SystemInfo, deep.as_bytes()),
            Err(ProjectionError::InvalidResponse)
        );
    }
}
