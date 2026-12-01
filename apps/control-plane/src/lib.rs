#![forbid(unsafe_code)]

//! Read-only HTTP adapter for the existing Enterprise operator service core.
//!
//! This crate deliberately does not create an identity provider, database
//! repository, audit backend, session issuer or listener. A customer-hosted
//! composition root must inject those trusted adapters before exposing the
//! router. The overview request is authenticated by the existing policy
//! service and is executed on Tokio's blocking pool because the policy ports
//! are synchronous.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::{to_bytes, Body};
use axum::extract::{OriginalUri, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, PRAGMA, TRANSFER_ENCODING, VARY,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use ujani_enterprise_policy::operator_control_plane::{
    OperatorAuditSink, OperatorControlPlane, OperatorOverviewRepository, OperatorServiceError,
    OperatorSessionVerifier,
};
use ujani_enterprise_policy::operator_cookie::extract_operator_session_cookie;
use ujani_enterprise_policy::operator_http_contract::{
    resolve_route, HttpMethod, OperatorHttpRoute,
};
use ujani_enterprise_policy::operator_session_revocation::{
    OperatorSessionRevocationStore, RevocableOperatorSessionVerifier,
};

pub const OPERATOR_OVERVIEW_PATH: &str = "/api/v1/operator/overview";

/// Synchronous service port. Implementations must verify the session and its
/// durable revocation state, scope repository reads to its authenticated tenant, validate
/// the response and durably audit the read before returning JSON.
pub trait OperatorOverviewService: Send + Sync + 'static {
    fn get_overview_json(
        &self,
        session_token: &str,
        now_unix_ms: u64,
    ) -> Result<String, OperatorServiceError>;
}

impl<V, S, R, A> OperatorOverviewService
    for OperatorControlPlane<RevocableOperatorSessionVerifier<V, S>, R, A>
where
    V: OperatorSessionVerifier + 'static,
    S: OperatorSessionRevocationStore + 'static,
    R: OperatorOverviewRepository + 'static,
    A: OperatorAuditSink + 'static,
{
    fn get_overview_json(
        &self,
        session_token: &str,
        now_unix_ms: u64,
    ) -> Result<String, OperatorServiceError> {
        self.get_overview(session_token, now_unix_ms)
            .map(|overview| overview.to_json())
    }
}

#[derive(Clone)]
struct AppState {
    service: Arc<dyn OperatorOverviewService>,
}

/// Build the read-only router around already-configured, trusted service
/// adapters. Do not expose it until the host has a real identity-provider
/// adapter, durable tenant repository, durable audit sink, TLS termination,
/// and customer-owned key custody configured.
pub fn router(service: Arc<dyn OperatorOverviewService>) -> Router {
    Router::new()
        .route(OPERATOR_OVERVIEW_PATH, get(operator_overview))
        .fallback(not_found)
        .layer(middleware::from_fn(security_headers))
        .with_state(AppState { service })
}

async fn operator_overview(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    request: Request,
) -> Response {
    if uri.query().is_some() {
        return json_response(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#);
    }

    let Some(contract) = resolve_route(HttpMethod::Get, uri.path()) else {
        return json_response(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#);
    };
    if contract.route != OperatorHttpRoute::OperatorOverview || contract.max_body_bytes != 0 {
        return json_response(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#);
    }

    let (parts, body) = request.into_parts();
    if is_cross_site_browser_request(&parts.headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            r#"{"error":"cross_origin_request_rejected"}"#,
        );
    }
    if has_unexpected_body(&parts.headers) {
        return json_response(
            StatusCode::BAD_REQUEST,
            r#"{"error":"request_body_not_allowed"}"#,
        );
    }
    match tokio::time::timeout(Duration::from_secs(2), to_bytes(body, 0)).await {
        Ok(Ok(bytes)) if bytes.is_empty() => {}
        Ok(Err(_)) | Ok(Ok(_)) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                r#"{"error":"request_body_not_allowed"}"#,
            );
        }
        Err(_) => {
            return json_response(
                StatusCode::REQUEST_TIMEOUT,
                r#"{"error":"request_body_timeout"}"#,
            );
        }
    }

    let cookie_values: Result<Vec<&str>, _> = parts
        .headers
        .get_all(COOKIE)
        .iter()
        .map(HeaderValue::to_str)
        .collect();
    let Ok(cookie_values) = cookie_values else {
        return json_response(StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#);
    };
    let Ok(session_token) = extract_operator_session_cookie(&cookie_values) else {
        return json_response(StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#);
    };

    let Some(now_unix_ms) = current_unix_time_ms() else {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"service_unavailable"}"#,
        );
    };
    let service = Arc::clone(&state.service);
    let session_token = session_token.to_owned();

    match tokio::task::spawn_blocking(move || {
        service.get_overview_json(&session_token, now_unix_ms)
    })
    .await
    {
        Ok(Ok(body)) => json_response(StatusCode::OK, body),
        Ok(Err(OperatorServiceError::Unauthorized)) => {
            json_response(StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#)
        }
        Ok(Err(_)) | Err(_) => json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"service_unavailable"}"#,
        ),
    }
}

async fn not_found() -> Response {
    json_response(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#)
}

async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    let _ = headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let _ = headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    let _ = headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    let _ = headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    let _ = headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    let _ = headers.insert(VARY, HeaderValue::from_static("Cookie"));
    response
}

fn json_response(status: StatusCode, body: impl Into<Body>) -> Response {
    let mut response = Response::new(body.into());
    *response.status_mut() = status;
    let _ = response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    response
}

fn is_cross_site_browser_request(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all("sec-fetch-site").iter();
    match values.next() {
        Some(value) => values.next().is_some() || value.as_bytes() != b"same-origin",
        None => false,
    }
}

fn has_unexpected_body(headers: &HeaderMap) -> bool {
    let mut content_lengths = headers.get_all(CONTENT_LENGTH).iter();
    if let Some(content_length) = content_lengths.next() {
        if content_lengths.next().is_some() || content_length.as_bytes() != b"0" {
            return true;
        }
    }
    headers.contains_key(TRANSFER_ENCODING)
}

fn current_unix_time_ms() -> Option<u64> {
    let duration = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    u64::try_from(duration.as_millis()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{Method, Request as HttpRequest};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::ServiceExt;

    struct MockService {
        calls: AtomicUsize,
        error: Option<OperatorServiceError>,
    }

    impl MockService {
        fn success() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                error: None,
            }
        }

        fn failing(error: OperatorServiceError) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                error: Some(error),
            }
        }
    }

    impl OperatorOverviewService for MockService {
        fn get_overview_json(
            &self,
            _session_token: &str,
            _now_unix_ms: u64,
        ) -> Result<String, OperatorServiceError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match self.error {
                Some(error) => Err(error),
                None => Ok(r#"{"schema_version":1,"tenant_id":"tenant-a"}"#.to_string()),
            }
        }
    }

    fn valid_cookie() -> String {
        format!("__Host-ujani_operator_session=01020304.{}", "ab".repeat(32))
    }

    fn request(method: Method, uri: &str) -> HttpRequest<Body> {
        HttpRequest::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn overview_requires_a_single_session_cookie_before_service_dispatch() {
        let service = Arc::new(MockService::success());
        let response = router(service.clone())
            .oneshot(request(Method::GET, OPERATOR_OVERVIEW_PATH))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(service.calls.load(Ordering::SeqCst), 0);
        assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
    }

    #[tokio::test]
    async fn valid_cookie_reaches_only_the_read_only_overview_service() {
        let service = Arc::new(MockService::success());
        let mut request = request(Method::GET, OPERATOR_OVERVIEW_PATH);
        let _ = request
            .headers_mut()
            .insert(COOKIE, HeaderValue::from_str(&valid_cookie()).unwrap());
        let _ = request.headers_mut().insert(
            HeaderName::from_static("sec-fetch-site"),
            HeaderValue::from_static("same-origin"),
        );
        let response = router(service.clone()).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(service.calls.load(Ordering::SeqCst), 1);
        assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(
            response.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
    }

    #[tokio::test]
    async fn duplicate_cookies_are_rejected_before_service_dispatch() {
        let service = Arc::new(MockService::success());
        let cookie = valid_cookie();
        let mut request = request(Method::GET, OPERATOR_OVERVIEW_PATH);
        let _ = request
            .headers_mut()
            .append(COOKIE, HeaderValue::from_str(&cookie).unwrap());
        let _ = request
            .headers_mut()
            .append(COOKIE, HeaderValue::from_str(&cookie).unwrap());
        let response = router(service.clone()).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(service.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn cross_site_fetch_metadata_is_rejected_before_service_dispatch() {
        let service = Arc::new(MockService::success());
        let mut cross_site = request(Method::GET, OPERATOR_OVERVIEW_PATH);
        let _ = cross_site.headers_mut().insert(
            HeaderName::from_static("sec-fetch-site"),
            HeaderValue::from_static("cross-site"),
        );
        let response = router(service.clone()).oneshot(cross_site).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let mut same_site = request(Method::GET, OPERATOR_OVERVIEW_PATH);
        let _ = same_site.headers_mut().insert(
            HeaderName::from_static("sec-fetch-site"),
            HeaderValue::from_static("same-site"),
        );
        let response = router(service.clone()).oneshot(same_site).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(service.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn query_strings_and_get_bodies_are_rejected() {
        let service = Arc::new(MockService::success());
        let query = router(service.clone())
            .oneshot(request(
                Method::GET,
                "/api/v1/operator/overview?tenant=tenant-b",
            ))
            .await
            .unwrap();
        assert_eq!(query.status(), StatusCode::NOT_FOUND);

        let mut with_body = request(Method::GET, OPERATOR_OVERVIEW_PATH);
        let _ = with_body
            .headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from_static("1"));
        let body = router(service.clone()).oneshot(with_body).await.unwrap();
        assert_eq!(body.status(), StatusCode::BAD_REQUEST);

        let without_length = HttpRequest::builder()
            .method(Method::GET)
            .uri(OPERATOR_OVERVIEW_PATH)
            .header(COOKIE, HeaderValue::from_str(&valid_cookie()).unwrap())
            .body(Body::from("unexpected body"))
            .unwrap();
        let unknown_length_body = router(service.clone())
            .oneshot(without_length)
            .await
            .unwrap();
        assert_eq!(unknown_length_body.status(), StatusCode::BAD_REQUEST);
        assert_eq!(service.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn non_get_methods_and_unknown_paths_never_reach_the_service() {
        let service = Arc::new(MockService::success());
        let post = router(service.clone())
            .oneshot(request(Method::POST, OPERATOR_OVERVIEW_PATH))
            .await
            .unwrap();
        assert_eq!(post.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_ne!(
            post.headers()
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/json; charset=utf-8")
        );
        let unknown = router(service.clone())
            .oneshot(request(Method::GET, "/api/v1/operator/overview/"))
            .await
            .unwrap();
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
        assert_eq!(service.calls.load(Ordering::SeqCst), 0);
        assert_eq!(unknown.headers().get(CACHE_CONTROL).unwrap(), "no-store");
    }

    #[tokio::test]
    async fn duplicate_fetch_metadata_headers_are_rejected_before_service_dispatch() {
        let service = Arc::new(MockService::success());
        let mut request = request(Method::GET, OPERATOR_OVERVIEW_PATH);
        let _ = request
            .headers_mut()
            .insert(COOKIE, HeaderValue::from_str(&valid_cookie()).unwrap());
        let fetch_site = HeaderName::from_static("sec-fetch-site");
        let _ = request.headers_mut().append(
            fetch_site.clone(),
            HeaderValue::from_static("same-origin"),
        );
        let _ = request.headers_mut().append(
            fetch_site,
            HeaderValue::from_static("same-origin"),
        );

        let response = router(service.clone()).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(service.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn service_failures_are_not_exposed_as_internal_details() {
        let service = Arc::new(MockService::failing(OperatorServiceError::AuditUnavailable));
        let mut request = request(Method::GET, OPERATOR_OVERVIEW_PATH);
        let _ = request
            .headers_mut()
            .insert(COOKIE, HeaderValue::from_str(&valid_cookie()).unwrap());
        let response = router(service).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
