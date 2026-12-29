use axum::{
    body::Body,
    http::{header, HeaderMap, HeaderValue},
    response::Response,
};

pub(crate) fn see_other(headers: &HeaderMap, location: &str) -> Response {
    let mut best = [None, None];
    let options = ["text/plain", "text/html"];
    for (index, entry) in headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|entry| entry.to_str().ok())
        .flat_map(|entry| entry.split(','))
        .enumerate()
    {
        let mut fields = entry.split(';');
        let mime = fields.next().unwrap_or("").trim();
        let quality = fields
            .find_map(|field| {
                let (key, value) = field.trim().split_once('=')?;
                key.eq_ignore_ascii_case("q")
                    .then(|| value.trim().parse::<f32>().unwrap_or(0.0))
            })
            .unwrap_or(1.0);
        if !(0.0..=1.0).contains(&quality) {
            continue;
        }
        for (slot, option) in best.iter_mut().zip(options) {
            let specificity = if mime.eq_ignore_ascii_case(option) {
                2
            } else if mime.eq_ignore_ascii_case("text/*") {
                1
            } else if mime == "*/*" {
                0
            } else {
                continue;
            };
            if slot.is_none_or(|(rank, _, _)| specificity > rank) {
                *slot = Some((specificity, quality, index));
            }
        }
    }
    let selected = best
        .iter()
        .enumerate()
        .filter_map(|(index, match_)| {
            let (specificity, quality, order) = (*match_)?;
            (quality > 0.0).then_some((index, quality, specificity, order))
        })
        .max_by(|left, right| {
            left.1
                .total_cmp(&right.1)
                .then(left.2.cmp(&right.2))
                .then(right.3.cmp(&left.3))
                .then(right.0.cmp(&left.0))
        })
        .map(|value| value.0)
        .or_else(|| (!headers.contains_key(header::ACCEPT)).then_some(0));
    let (content_type, body) = match selected {
        Some(0) => (
            Some("text/plain; charset=utf-8"),
            format!("See Other. Redirecting to {location}"),
        ),
        Some(_) => (
            Some("text/html; charset=utf-8"),
            format!(
                "<p>See Other. Redirecting to {}</p>",
                crate::member::console::escape(location)
            ),
        ),
        None => (None, String::new()),
    };
    let Ok(mut value) = HeaderValue::from_str(location) else {
        return crate::viewer::status(500);
    };
    value.set_sensitive(true);
    let mut response = Response::builder()
        .status(303)
        .header(header::LOCATION, value)
        .header(header::VARY, "Accept")
        .header(header::CONTENT_LENGTH, body.len());
    if let Some(content_type) = content_type {
        response = response.header(header::CONTENT_TYPE, content_type);
    }
    response.body(Body::from(body)).unwrap()
}

// The Node gateway applies this before dispatching any browser route.
pub(crate) async fn no_store(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    response
}
