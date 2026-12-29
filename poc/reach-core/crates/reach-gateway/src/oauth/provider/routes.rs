use super::*;
use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::Method,
    response::IntoResponse,
    Json,
};

pub(super) async fn authorize(State(provider): State<Enrollment>, request: Request) -> Response {
    let method = request.method().clone();
    if provider.browser.is_none() && !matches!(method, Method::GET | Method::POST) {
        return method_not_allowed("GET, POST");
    }
    if provider.browser.is_some() {
        return super::browser::authorize(&provider, request).await;
    }
    let rate = provider.charge("authorize", None, 100, TOKEN_WINDOW_MS);
    if rate.exceeded() {
        return rate.apply(json_reply(StatusCode::TOO_MANY_REQUESTS, json!({
            "error":"too_many_requests","error_description":"You have exceeded the rate limit for authorization requests"
        })));
    }
    let (parts, body) = request.into_parts();
    let fields = if method == Method::GET {
        form_fields(parts.uri.query().unwrap_or_default().as_bytes())
    } else {
        form_parts(&parts.headers, body, 100 * 1024).await
    };
    let response = match fields {
        Ok(fields) => provider
            .begin(&parts, fields)
            .await
            .unwrap_or_else(OAuthError::reply),
        Err(error) => error.reply(),
    };
    rate.apply(response)
}

pub(super) async fn register(State(provider): State<Enrollment>, request: Request) -> Response {
    if request.method() == Method::OPTIONS {
        return preflight();
    }
    if request.method() != Method::POST {
        return cors(method_not_allowed("POST"));
    }
    let rate = provider.charge(
        "register",
        None,
        provider.registration_limit() as u64,
        3_600_000,
    );
    if rate.exceeded() {
        return cors(rate.apply(json_reply(StatusCode::TOO_MANY_REQUESTS, json!({
            "error":"too_many_requests","error_description":"You have exceeded the rate limit for client registration requests"
        }))));
    }
    let registration = async {
        let invalid = OAuthError::client("invalid_client_metadata", "Unsupported client registration");
        let Some(content_type) = request.headers().get(header::CONTENT_TYPE).and_then(|value| value.to_str().ok()) else {
            return Err(invalid);
        };
        if !content_type.split(';').next().unwrap_or_default().trim().eq_ignore_ascii_case("application/json") {
            return Err(invalid);
        }
        let bytes = to_bytes(request.into_body(), 100 * 1024).await.map_err(|_| invalid)?;
        let metadata: Value = serde_json::from_slice(&bytes).map_err(|_| invalid)?;
        let redirects: Vec<String> = serde_json::from_value(metadata["redirect_uris"].clone()).map_err(|_| invalid)?;
        if !provider.valid_callbacks(&redirects) || metadata["token_endpoint_auth_method"] != "none"
            || metadata.get("client_secret").is_some()
            || !subset(metadata.get("grant_types"), &["authorization_code", "refresh_token"])
            || !subset(metadata.get("response_types"), &["code"])
        {
            return Err(invalid);
        }
        let now = provider.now();
        let metadata = ClientMetadata { client_id: Uuid::new_v4().to_string(), client_id_issued_at: Some(now), redirect_uris: redirects };
        let mut state = provider.state.lock().unwrap();
        state.reap_clients(now);
        state.make_registration_room(provider.registration_limit().max(32));
        state.clients.insert(metadata.client_id.clone(), StoredClient { metadata: metadata.clone(), last_used: now });
        Ok(json_reply(StatusCode::CREATED, json!({
            "client_id": metadata.client_id, "client_id_issued_at": now, "redirect_uris": metadata.redirect_uris,
            "token_endpoint_auth_method":"none", "grant_types":["authorization_code","refresh_token"], "response_types":["code"],
        })))
    }.await;
    cors(rate.apply(registration.unwrap_or_else(OAuthError::reply)))
}

pub(super) async fn token(State(provider): State<Enrollment>, request: Request) -> Response {
    if request.method() == Method::OPTIONS {
        return preflight();
    }
    if request.method() != Method::POST {
        return cors(method_not_allowed("POST"));
    }
    let fields = form(request, 16 * 1024).await;
    let mut rate = provider.token_rate(fields.as_ref().ok());
    let response = if rate.exceeded() {
        rate.refuse()
    } else {
        let reply = async {
            let fields = fields?;
            provider.expire().await;
            let client = fields.get("client_id").ok_or(REQUEST)?;
            // A client that holds a connection was identified when it got it. Its address need not answer again for every token:
            // an outage over there must not cost the connection here.
            if !provider.holds(client) && provider.client(client).await.is_none() {
                return Err(UNKNOWN_CLIENT);
            }
            match fields.get("grant_type").map(String::as_str) {
                Some("authorization_code") => provider.exchange(client, &fields).await,
                Some("refresh_token") => provider.refresh(client, &fields).await,
                Some(_) => Err(OAuthError::client(
                    "unsupported_grant_type",
                    "The grant type is not supported by this authorization server.",
                )),
                None => Err(REQUEST),
            }
        }
        .await;
        rate.apply(reply.unwrap_or_else(OAuthError::reply))
    };
    cors(response)
}

pub(super) async fn revoke(State(provider): State<Enrollment>, request: Request) -> Response {
    if request.method() == Method::OPTIONS {
        return preflight();
    }
    if request.method() != Method::POST {
        return cors(method_not_allowed("POST"));
    }
    let rate = provider.charge("revoke", None, 50, TOKEN_WINDOW_MS);
    if rate.exceeded() {
        return cors(rate.apply(json_reply(StatusCode::TOO_MANY_REQUESTS, json!({
            "error":"too_many_requests","error_description":"You have exceeded the rate limit for token revocation requests"
        }))));
    }
    let reply = async {
        let fields = form(request, 100 * 1024).await?;
        let client = fields.get("client_id").ok_or(REQUEST)?;
        if !provider.holds(client) && provider.client(client).await.is_none() {
            return Err(UNKNOWN_CLIENT);
        }
        let token = fields.get("token").ok_or(REQUEST)?;
        if opaque(token) {
            let owner = {
                let state = provider.state.lock().unwrap();
                let hash = digest(token);
                state
                    .access
                    .get(&hash)
                    .or_else(|| state.refresh.get(&hash))
                    .and_then(|token| (token.client == *client).then(|| token.owner.clone()))
                    .or_else(|| {
                        state
                            .spent
                            .get(&hash)
                            .filter(|spent| spent.record.client == *client)
                            .map(|spent| spent.record.owner.clone())
                    })
            };
            if let Some(owner) = owner {
                provider
                    .revoke_connection(&owner, GrantEnd::ClientRevoked)
                    .await;
            }
        }
        if provider.storage_failed() {
            return Err(STORAGE);
        }
        Ok(json_reply(StatusCode::OK, json!({})))
    }
    .await;
    cors(rate.apply(reply.unwrap_or_else(OAuthError::reply)))
}

async fn form(request: Request, limit: usize) -> Result<Fields, OAuthError> {
    let (parts, body) = request.into_parts();
    form_parts(&parts.headers, body, limit).await
}

pub(super) async fn form_parts(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
) -> Result<Fields, OAuthError> {
    if !headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
    {
        return Err(REQUEST);
    }
    let bytes = to_bytes(body, limit).await.map_err(|_| REQUEST)?;
    form_fields(&bytes)
}

fn form_fields(bytes: &[u8]) -> Result<Fields, OAuthError> {
    let mut fields = HashMap::new();
    for (name, value) in url::form_urlencoded::parse(bytes).take(1001) {
        if fields
            .insert(name.into_owned(), value.into_owned())
            .is_some()
            || fields.len() > 1000
        {
            return Err(REQUEST);
        }
    }
    Ok(fields)
}

fn subset(value: Option<&Value>, allowed: &[&str]) -> bool {
    value.is_none_or(|value| {
        value.as_array().is_some_and(|list| {
            list.iter()
                .all(|item| item.as_str().is_some_and(|item| allowed.contains(&item)))
        })
    })
}

pub(super) fn json_reply(status: StatusCode, value: Value) -> Response {
    (status, [("cache-control", "no-store")], Json(value)).into_response()
}

pub(super) fn redirect_reply(url: &str) -> Reply {
    Response::builder()
        .status(302)
        .header(header::LOCATION, url)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::VARY, "Accept")
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(format!("Found. Redirecting to {url}")))
        .map_err(|_| REQUEST)
}

fn method_not_allowed(methods: &'static str) -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [("allow", methods)],
        Json(json!({"error":"method_not_allowed","error_description":"Method Not Allowed"})),
    )
        .into_response()
}

fn cors(mut response: Response) -> Response {
    response.headers_mut().insert(
        "access-control-allow-origin",
        header::HeaderValue::from_static("*"),
    );
    response
}

fn preflight() -> Response {
    cors(
        Response::builder()
            .status(204)
            .header(
                "access-control-allow-methods",
                "GET,HEAD,PUT,PATCH,POST,DELETE",
            )
            .header("vary", "Access-Control-Request-Headers")
            .body(Body::empty())
            .unwrap(),
    )
}
