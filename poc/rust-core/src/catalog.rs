//! Pure metadata catalog for the two existing verified PoC operations.
//! No API paths, execution, authentication or candidate promotion.
use serde_json::{json, Value};
const AREAS: [&str; 11] = [
    "authentication",
    "system",
    "sensor",
    "connector",
    "data",
    "detection",
    "event",
    "case",
    "parser",
    "ids",
    "report",
];
const OPERATIONS: [(&str, &str, bool); 2] = [
    ("auth.status", "Native authentication state", false),
    ("user.current", "Check current native user read", true),
];
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogError {
    InvalidInput,
}
fn metadata((id, summary, auth): (&str, &str, bool)) -> Value {
    json!({"operation_id":id,"summary":summary,"area":"authentication","effect":"read","risk_class":"ordinary_read","native_auth_required":auth,"verification":"poc-only","product_version":"7.0.0"})
}
// ECMAScript whitespace, including BOM but not NEL or U+0085.
fn js_whitespace(c: char) -> bool {
    matches!(c,'\u{0009}'..='\u{000d}'|'\u{0020}'|'\u{00a0}'|'\u{1680}'|'\u{2000}'..='\u{200a}'|'\u{2028}'|'\u{2029}'|'\u{202f}'|'\u{205f}'|'\u{3000}'|'\u{feff}')
}
fn integer(v: Option<&Value>, default: usize, max: usize) -> Result<usize, CatalogError> {
    match v {
        None => Ok(default),
        Some(v) => match v.as_f64() {
            Some(n) if n.fract() == 0.0 && n >= 1.0 && n <= max as f64 => Ok(n as usize),
            _ => Err(CatalogError::InvalidInput),
        },
    }
}
pub fn search(input: &Value) -> Result<Value, CatalogError> {
    let input = input.as_object().ok_or(CatalogError::InvalidInput)?;
    if input
        .keys()
        .any(|k| !matches!(k.as_str(), "query" | "area" | "page" | "page_size"))
    {
        return Err(CatalogError::InvalidInput);
    }
    let query = match input.get("query") {
        None => "",
        Some(v) => v.as_str().ok_or(CatalogError::InvalidInput)?,
    };
    if query.encode_utf16().count() > 128
        || query.chars().any(|c| c <= '\u{001f}' || c == '\u{007f}')
    {
        return Err(CatalogError::InvalidInput);
    }
    let area = match input.get("area") {
        None => None,
        Some(v) => Some(
            v.as_str()
                .filter(|a| AREAS.contains(a))
                .ok_or(CatalogError::InvalidInput)?,
        ),
    };
    let page = integer(input.get("page"), 1, 10000)?;
    let page_size = integer(input.get("page_size"), 20, 50)?;
    let query = query.to_lowercase();
    let terms: Vec<_> = query
        .split(js_whitespace)
        .filter(|x| !x.is_empty())
        .collect();
    let found: Vec<_> = OPERATIONS
        .into_iter()
        .filter(|(id, summary, _)| {
            let haystack = format!("{id} {summary} authentication").to_lowercase();
            area.is_none_or(|a| a == "authentication") && terms.iter().all(|t| haystack.contains(t))
        })
        .collect();
    let total = found.len();
    let offset = (page - 1) * page_size;
    let operations: Vec<_> = found
        .into_iter()
        .skip(offset)
        .take(page_size)
        .map(metadata)
        .collect();
    Ok(
        json!({"operations":operations,"pagination":{"page":page,"page_size":page_size,"total":total,"has_more":offset+page_size<total}}),
    )
}
pub fn describe(id: &str) -> Option<Value> {
    let op = OPERATIONS.into_iter().find(|(i, _, _)| *i == id)?;
    let (field, schema) = if id == "auth.status" {
        ("authenticated", json!({"type":"boolean"}))
    } else {
        ("current_user_read", json!({"type":"boolean","const":true}))
    };
    Some(
        json!({"operation":metadata(op),"parameters":{"type":"object","properties":{},"additionalProperties":false},"result_schema":{"type":"object","properties":{"status":{"const":"OK"},(field):schema},"required":["status",field],"additionalProperties":false}}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn approved_metadata_matches_existing_source_and_candidates_stay_hidden() {
        let source: Value =
            serde_json::from_str(include_str!("../../browser/operation_catalog.json")).unwrap();
        let discovered: Value =
            serde_json::from_str(include_str!("../../mcp/discovered_catalog.json")).unwrap();
        assert_eq!(source["version"], "7.0.0");
        assert_eq!(source["status"], "poc-only");
        let ops = source["operations"].as_array().unwrap();
        assert_eq!(ops.len(), OPERATIONS.len());
        for (row, (id, _, auth)) in ops.iter().zip(OPERATIONS) {
            assert_eq!(row["id"], id);
            assert_eq!(row["native_auth_required"], auth);
            assert_eq!(row["effect"], "read");
        }
        for row in discovered["entries"].as_array().unwrap() {
            let id = row["id"].as_str().unwrap();
            assert!(describe(id).is_none());
            assert_eq!(
                search(&json!({"query":id})).unwrap()["pagination"]["total"],
                0
            );
        }
        assert_eq!(search(&json!({})).unwrap()["pagination"]["total"], 2);
    }
    #[test]
    fn invalid_or_unbounded_inputs_are_denied() {
        for input in [
            json!(null),
            json!([]),
            json!({"query":null}),
            json!({"query":"x".repeat(129)}),
            json!({"query":"😀".repeat(65)}),
            json!({"query":"x\n"}),
            json!({"page":0}),
            json!({"page_size":51}),
            json!({"page":1.5}),
            json!({"area":"unverified"}),
            json!({"include_unverified":true}),
            json!({"page":true}),
        ] {
            assert_eq!(search(&input), Err(CatalogError::InvalidInput));
        }
    }
}
