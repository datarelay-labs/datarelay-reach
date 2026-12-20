use serde_json::Value;
use worker_protocol::{encode_frame, ErrorCode, Header};

pub fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "{text}");
    (0..text.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&text[offset..offset + 2], 16).unwrap())
        .collect()
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(result, "{byte:02x}").unwrap();
    }
    result
}

pub fn u64_field(value: &Value) -> Result<u64, ErrorCode> {
    value
        .as_str()
        .and_then(|text| text.parse().ok())
        .ok_or(ErrorCode::FIELD_RANGE)
}

fn unsigned<T: TryFrom<u64>>(value: &Value) -> Result<T, ErrorCode> {
    value
        .as_u64()
        .and_then(|number| T::try_from(number).ok())
        .ok_or(ErrorCode::FIELD_RANGE)
}

pub fn encode(vector: &Value) -> Result<String, ErrorCode> {
    let header = &vector["header"];
    let header = Header {
        version: unsigned(&header["version"])?,
        kind: unsigned(&header["kind"])?,
        flags: unsigned(&header["flags"])?,
        id: u64_field(&header["id"])?,
        generation: u64_field(&header["generation"])?,
        deadline: u64_field(&header["deadline"])?,
    };
    encode_frame(header, &unhex(vector["payloadHex"].as_str().unwrap())).map(|bytes| hex(&bytes))
}
