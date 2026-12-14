pub mod catalog;
pub mod client_metadata;
pub mod confirmation;
pub mod mcp;
pub mod member;
pub mod oauth;
pub mod sites;
pub mod viewer;

use axum::{
    body::Body,
    extract::{Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::Response,
    Router,
};
use std::io;
use tokio::net::TcpListener;

pub struct Gateway;

pub struct GatewayConfig {
    pub mcp: mcp::Mcp,
    pub viewer: viewer::Viewer,
    /// Trusted OAuth provider routes, including discovery and consent.
    pub authorization: Router,
}

impl Gateway {
    pub fn router(config: GatewayConfig) -> Router {
        config
            .mcp
            .router()
            .nest("/native-login", config.viewer.router())
            .merge(config.authorization)
            .layer(middleware::from_fn_with_state(config.mcp, host_origin))
    }

    /// The private HTTP listener is placed behind the deployment's trusted TLS proxy.
    pub async fn serve(config: GatewayConfig) -> io::Result<()> {
        let address = config
            .mcp
            .listener()
            .filter(|address| address.ip().is_loopback() && address.port() != 0)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Configured loopback address and port required",
                )
            })?;
        let listener = TcpListener::bind(address).await?;
        axum::serve(listener, Self::router(config)).await
    }
}

async fn host_origin(State(mcp): State<mcp::Mcp>, request: Request<Body>, next: Next) -> Response {
    if !mcp.trusted_headers(request.headers()) {
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header("cache-control", "no-store")
            .header("connection", "close")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"error":"MCP request rejected","effect":"none"}"#,
            ))
            .unwrap();
    }
    next.run(request).await
}
