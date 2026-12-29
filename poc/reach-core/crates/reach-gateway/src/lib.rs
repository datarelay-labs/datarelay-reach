mod browser_redirect;
mod calendar;
pub mod catalog;
pub mod client_metadata;
pub mod confirmation;
pub mod desktop_login;
pub mod desktop_viewer;
pub mod limits;
pub mod mcp;
pub mod member;
pub mod oauth;
pub mod owner;
mod private_body;
mod shell;
pub mod site_ticket;
pub mod sites;
pub mod tls_probe;
pub mod viewer;
pub mod workspace;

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

    pub fn router_with_desktop(
        config: GatewayConfig,
        desktop: &desktop_login::DesktopLogin,
    ) -> Router {
        Self::router_with_desktop_view(config, desktop, None)
    }

    /// As `router_with_desktop`, with the person's view of a desktop served as well.
    pub fn router_with_desktop_view(
        config: GatewayConfig,
        desktop: &desktop_login::DesktopLogin,
        view: Option<&desktop_viewer::DesktopViewer>,
    ) -> Router {
        let desktop_routes = desktop.router().layer(middleware::from_fn_with_state(
            config.mcp.clone(),
            desktop_host_origin,
        ));
        let view_routes = view.map(|view| {
            view.router().layer(middleware::from_fn_with_state(
                config.mcp.clone(),
                host_origin,
            ))
        });
        let router = Self::router(config).merge(desktop_routes);
        match view_routes {
            Some(routes) => router.merge(routes),
            None => router,
        }
    }

    pub async fn serve_with_desktop(
        config: GatewayConfig,
        desktop: &desktop_login::DesktopLogin,
    ) -> io::Result<()> {
        let listener = Self::listen(&config).await?;
        axum::serve(listener, Self::router_with_desktop(config, desktop)).await
    }

    /// The private HTTP listener is placed behind the deployment's trusted TLS proxy.
    pub async fn serve(config: GatewayConfig) -> io::Result<()> {
        let listener = Self::listen(&config).await?;
        axum::serve(listener, Self::router(config)).await
    }

    async fn listen(config: &GatewayConfig) -> io::Result<TcpListener> {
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
        TcpListener::bind(address).await
    }
}

async fn host_origin(State(mcp): State<mcp::Mcp>, request: Request<Body>, next: Next) -> Response {
    if mcp.trusted_headers(request.headers()) {
        return next.run(request).await;
    }
    rejected_host()
}

async fn desktop_host_origin(
    State(mcp): State<mcp::Mcp>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let path = request
        .uri()
        .path_and_query()
        .map_or("", |path| path.as_str());
    if mcp.trusted_headers(request.headers())
        || (desktop_login::referrerless(request.method(), path, request.headers())
            && mcp.trusted_host(request.headers()))
    {
        return next.run(request).await;
    }
    rejected_host()
}

fn rejected_host() -> Response {
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header("cache-control", "no-store")
        .header("connection", "close")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"error":"MCP request rejected","effect":"none"}"#,
        ))
        .unwrap()
}
