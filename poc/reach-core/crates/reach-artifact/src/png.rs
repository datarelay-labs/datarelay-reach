//! What a capture must look like before the store keeps it: a PNG header with
//! sane dimensions, an optional tile, render facts and a source that is only
//! a page URL and title.

use serde_json::{json, Map, Value};

use crate::store::{Capture, MAX_CAPTURE_BYTES};

const SIGNATURE: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
const MAX_DIMENSION: u32 = 3840;
const MAX_PIXELS: u64 = 3840 * 2160;
const MAX_SAFE: i64 = 2_147_483_647;

pub fn dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 33
        || bytes.len() > MAX_CAPTURE_BYTES
        || bytes[..8] != SIGNATURE
        || bytes[8..12] != [0, 0, 0, 13]
        || &bytes[12..16] != b"IHDR"
    {
        return None;
    }
    let width = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
    let height = u32::from_be_bytes(bytes[20..24].try_into().ok()?);
    (width > 0
        && height > 0
        && width <= MAX_DIMENSION
        && height <= MAX_DIMENSION
        && u64::from(width) * u64::from(height) <= MAX_PIXELS)
        .then_some((width, height))
}

fn int_in(value: Option<&Value>, low: i64, high: i64) -> Option<i64> {
    let number = value?.as_i64().or_else(|| {
        value?
            .as_f64()
            .filter(|f| f.fract() == 0.0)
            .map(|f| f as i64)
    })?;
    (low..=high).contains(&number).then_some(number)
}

fn ratio(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_f64)
        .is_some_and(|number| number.is_finite() && number > 0.0 && number <= 3840.0)
}

pub fn project_render(render: &Value) -> Option<Value> {
    let viewport = render.get("css_viewport");
    let width = int_in(viewport.and_then(|v| v.get("width")), 1, MAX_SAFE)?;
    let height = int_in(viewport.and_then(|v| v.get("height")), 1, MAX_SAFE)?;
    let method = render
        .get("method")
        .and_then(Value::as_str)
        .filter(|m| ["native", "scroll_clip", "C0", "C2"].contains(m))?;
    if !ratio(render.get("dpr")) || !ratio(render.get("scale")) {
        return None;
    }
    let upscaled = render.get("upscaled").and_then(Value::as_bool)?;
    let layout_changed = render.get("layout_changed").and_then(Value::as_bool)?;
    Some(json!({
        "css_viewport": {"width": width, "height": height},
        "dpr": render["dpr"], "scale": render["scale"], "method": method, "upscaled": upscaled, "layout_changed": layout_changed
    }))
}

fn plain(value: &str) -> bool {
    !value.chars().any(|c| {
        c <= '\u{1f}' || ('\u{7f}'..='\u{9f}').contains(&c) || c == '\u{2028}' || c == '\u{2029}'
    })
}

/// The only source facts kept are the page URL and title; any other shape is rejected, never stored.
pub fn project_source(source: Option<&Value>) -> Option<Map<String, Value>> {
    let Some(source) = source else {
        return Some(Map::new());
    };
    let object = source.as_object()?;
    let url = object.get("url")?;
    if let Some(text) = url.as_str() {
        let lower = text.to_ascii_lowercase();
        if !plain(text)
            || text.encode_utf16().count() > 2048
            || !(lower.starts_with("http://") || lower.starts_with("https://"))
        {
            return None;
        }
    } else if !url.is_null() {
        return None;
    }
    let redacted = match object.get("url_redacted") {
        None => false,
        Some(Value::Bool(true)) => true,
        Some(_) => return None,
    };
    let title = object.get("title")?;
    if let Some(text) = title.as_str() {
        if !plain(text) || text.encode_utf16().count() > 200 {
            return None;
        }
    } else if !title.is_null() {
        return None;
    }
    let mut out = Map::new();
    out.insert("source_url".into(), url.clone());
    if redacted {
        out.insert("source_url_redacted".into(), json!(true));
    }
    out.insert("source_title".into(), title.clone());
    Some(out)
}

pub fn capture_fields(
    capture: &Capture,
    scope: &Value,
    render: Option<&Value>,
    source: &Map<String, Value>,
) -> Option<Map<String, Value>> {
    let (width, height) = dimensions(&capture.bytes)?;
    if capture
        .expected
        .is_some_and(|expected| expected != (width, height))
    {
        return None;
    }
    let mut fields = Map::new();
    fields.insert("mime_type".into(), json!("image/png"));
    fields.insert("width".into(), json!(width));
    fields.insert("height".into(), json!(height));
    fields.insert("scope".into(), scope.clone());
    if let Some(render) = render {
        fields.insert("render".into(), render.clone());
    }
    fields.extend(source.clone());
    if let Some(tile) = &capture.tile {
        let get = |key: &str| int_in(tile.get(key), 0, MAX_SAFE);
        let (index, x, y, w, h, overlap_x, overlap_y) = (
            get("index")?,
            get("x")?,
            get("y")?,
            get("width")?,
            get("height")?,
            get("overlap_x")?,
            get("overlap_y")?,
        );
        if index >= 600 || w < 1 || h < 1 || overlap_x >= w || overlap_y >= h {
            return None;
        }
        fields.insert("tile".into(), json!({"index": index, "x": x, "y": y, "width": w, "height": h, "overlap_x": overlap_x, "overlap_y": overlap_y}));
    }
    if let Some(tile) = &capture.tile {
        if let Some(total) = tile.get("total_tiles") {
            let count = int_in(Some(total), 1, 600)?;
            if count <= tile["index"].as_i64()? {
                return None;
            }
            fields.get_mut("tile")?["total_tiles"] = json!(count);
        }
    }
    Some(fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(width: u32, height: u32) -> Vec<u8> {
        let mut out = vec![0u8; 33];
        out[..8].copy_from_slice(&SIGNATURE);
        out[8..12].copy_from_slice(&13u32.to_be_bytes());
        out[12..16].copy_from_slice(b"IHDR");
        out[16..20].copy_from_slice(&width.to_be_bytes());
        out[20..24].copy_from_slice(&height.to_be_bytes());
        out
    }

    #[test]
    fn dimension_limits() {
        assert_eq!(dimensions(&header(3840, 2160)), Some((3840, 2160)));
        for (w, h) in [(0, 1), (1, 0), (3841, 1), (3840, 2161), (3840, 3840)] {
            assert!(dimensions(&header(w, h)).is_none(), "{w}x{h}");
        }
        assert!(dimensions(b"not png").is_none());
        assert!(dimensions(&header(1, 1)[..32]).is_none());
    }

    #[test]
    fn source_keeps_only_url_and_title() {
        assert!(project_source(None).unwrap().is_empty());
        assert!(project_source(Some(
            &json!({"url": "https://a.example/", "title": "T", "extra": 1})
        ))
        .is_some());
        for bad in [
            json!(null),
            json!([]),
            json!({"title": "T"}),
            json!({"url": "ftp://a", "title": null}),
            json!({"url": null, "title": "a\u{7}"}),
            json!({"url": null, "title": null, "url_redacted": false}),
        ] {
            assert!(project_source(Some(&bad)).is_none(), "{bad}");
        }
    }
}
