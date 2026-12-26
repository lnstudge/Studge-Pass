//! Library target for `studge-relay`.
//!
//! All application code lives here. The binary target (`src/main.rs`) is a
//! thin wrapper around `run()`. Integration tests in `relay/tests/` import
//! `studge_relay::test_helpers` to spawn real relay instances.

#![forbid(unsafe_code)]

pub(crate) mod config;
pub(crate) mod error;
pub(crate) mod extract;
pub(crate) mod routes;
pub(crate) mod state;
// The `#[allow(dead_code)]` here can be removed once every store method is
// called by an endpoint or a test — checked before the phase ends.
#[allow(dead_code)]
pub(crate) mod store;

pub use config::RelayConfig;
pub use error::ApiError;
pub use routes::members::members_message;
pub use routes::router;
pub use state::{RelayState, AUDIT_TABLE_CAP};
pub use store::RelayStore;

use axum::Router;
use std::time::Duration;
use tower_http::cors::{AllowHeaders, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;

/// Applies the headers every response carries (SPEC §7 hardening).
pub(crate) async fn security_headers(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::http::HeaderValue;
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("cache-control", HeaderValue::from_static("no-store"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    // S2-B.4: the relay's own clock, so clients can warn when their local
    // clock looks wrong. Clients only compare — they never change a date
    // from this value, because the relay may lie.
    if let Ok(value) = HeaderValue::from_str(&httpdate::fmt_http_date(std::time::SystemTime::now()))
    {
        headers.insert(axum::http::header::DATE, value);
    }
    response
}

/// A stalled request is dropped with the generic `unavailable` error, not an
/// empty 504, so every failure keeps the §7.8 shape.
pub(crate) async fn request_timeout(
    axum::extract::State(state): axum::extract::State<RelayState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let duration = Duration::from_secs(state.config().request_timeout_seconds);
    match tokio::time::timeout(duration, next.run(request)).await {
        Ok(response) => response,
        Err(_) => {
            tracing::warn!("request timed out");
            use axum::response::IntoResponse;
            crate::error::ApiError::Unavailable.into_response()
        }
    }
}

/// Builds the full application: routes, body limit, and optional CORS.
///
/// If `config.cors_origins` is non-empty each origin is added to a strict
/// `CorsLayer` (no wildcard, only the methods and headers the relay actually
/// uses). If the list is empty the layer is omitted — the relay is typically
/// deployed behind a reverse proxy that enforces CORS at the edge.
pub fn app(state: RelayState) -> Router {
    use axum::http::{HeaderValue, Method};

    let config = state.config().clone();
    // Two layers enforce the same configured limit: RequestBodyLimitLayer
    // rejects an over-long body at the service level, and DefaultBodyLimit
    // raises axum's extractor default (2 MiB) to the configured value —
    // without it the `Bytes` extractor silently refused bodies over 2 MiB
    // regardless of configuration (found 2026-12-24, S1 review fix 1.4).
    let router = routes::router(state)
        .layer(axum::extract::DefaultBodyLimit::max(config.max_body_bytes))
        .layer(RequestBodyLimitLayer::new(config.max_body_bytes));

    if config.cors_origins.is_empty() {
        router
    } else {
        let origins: Vec<HeaderValue> = config
            .cors_origins
            .iter()
            .filter_map(|o| o.parse().ok())
            .collect();
        let cors = CorsLayer::new()
            .allow_origin(origins)
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::DELETE,
                Method::OPTIONS,
            ])
            .allow_headers(AllowHeaders::list([
                axum::http::header::AUTHORIZATION,
                axum::http::header::CONTENT_TYPE,
            ]));
        router.layer(cors)
    }
}

/// Helpers for integration tests in `relay/tests/`. Always compiled so that
/// `tests/helpers.rs` can import `studge_relay::test_helpers` without needing
/// the test cfg (integration tests use the non-test build of the library).
pub mod test_helpers {
    use super::*;
    use std::net::SocketAddr;
    use studge_core::crypto::opaque::ServerSetupKey;

    /// Opens an in-memory SQLite database and runs migrations. Returns the
    /// error instead of panicking so the production policy (no `expect`
    /// outside tests) holds; test callers may `expect` freely.
    pub async fn in_memory_store() -> Result<RelayStore, ApiError> {
        RelayStore::open_in_memory().await
    }

    /// Builds the full axum `Router` for the given address, store and OPAQUE
    /// setup. The caller wraps it in `into_make_service_with_connect_info`.
    pub fn build_app(
        listen: SocketAddr,
        store: RelayStore,
        setup: ServerSetupKey,
    ) -> Result<Router, ApiError> {
        let config = RelayConfig {
            listen,
            ..RelayConfig::default()
        };
        let state = RelayState::new(config, store, setup)?;
        Ok(app(state))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[test]
    fn the_default_listen_address_is_loopback() {
        let config = RelayConfig::default();
        assert!(config.listen.ip().is_loopback());
    }

    #[tokio::test]
    async fn the_app_carries_the_security_headers() {
        let store = store::RelayStore::open_in_memory().await.expect("store");
        let setup = studge_core::crypto::opaque::ServerSetupKey::generate().expect("setup");
        let the_app = app(RelayState::new(RelayConfig::default(), store, setup).expect("state"));
        let response = the_app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        let value = response
            .headers()
            .get("x-content-type-options")
            .map(|value| value.to_str().expect("ascii"))
            .unwrap_or("");
        assert_eq!(value, "nosniff");

        // S2-B.4: every response carries the relay's clock as an IMF-fixdate
        // Date header, parseable and close to now.
        let date = response
            .headers()
            .get(axum::http::header::DATE)
            .expect("Date header")
            .to_str()
            .expect("ascii");
        let parsed = httpdate::parse_http_date(date).expect("IMF-fixdate");
        let skew = parsed
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after epoch")
            .as_secs()
            .abs_diff(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("after epoch")
                    .as_secs(),
            );
        assert!(skew < 60, "Date header must be close to now, skew {skew}s");
    }

    /// An allowed origin gets `access-control-allow-origin` back.
    #[tokio::test]
    async fn cors_layer_is_wired_when_origins_are_configured() {
        let store = store::RelayStore::open_in_memory().await.expect("store");
        let setup = studge_core::crypto::opaque::ServerSetupKey::generate().expect("setup");
        let config = RelayConfig {
            cors_origins: vec!["https://client.example".to_string()],
            ..RelayConfig::default()
        };
        let the_app = app(RelayState::new(config, store, setup).expect("state"));
        let response = the_app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/health")
                    .header("origin", "https://client.example")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        let acao = response
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(acao, "https://client.example");
    }

    /// Without configured origins the layer is absent, so no CORS header appears.
    #[tokio::test]
    async fn no_cors_header_when_origins_list_is_empty() {
        let store = store::RelayStore::open_in_memory().await.expect("store");
        let setup = studge_core::crypto::opaque::ServerSetupKey::generate().expect("setup");
        let the_app = app(RelayState::new(RelayConfig::default(), store, setup).expect("state"));
        let response = the_app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .header("origin", "https://attacker.example")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert!(
            response
                .headers()
                .get("access-control-allow-origin")
                .is_none(),
            "CORS header must be absent when no origins are configured"
        );
    }

    /// A disallowed origin does not get `access-control-allow-origin` back.
    #[tokio::test]
    async fn cors_disallowed_origin_gets_no_header() {
        let store = store::RelayStore::open_in_memory().await.expect("store");
        let setup = studge_core::crypto::opaque::ServerSetupKey::generate().expect("setup");
        let config = RelayConfig {
            cors_origins: vec!["https://allowed.example".to_string()],
            ..RelayConfig::default()
        };
        let the_app = app(RelayState::new(config, store, setup).expect("state"));
        let response = the_app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/health")
                    .header("origin", "https://attacker.example")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert!(
            response
                .headers()
                .get("access-control-allow-origin")
                .is_none(),
            "disallowed origin must not receive ACAO"
        );
    }
}
