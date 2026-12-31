#![forbid(unsafe_code)]

//! Customer-hosted HTTP adapter for the existing Enterprise policy service core.
//!
//! The router exposes a read-only operator overview and an optional, bounded
//! device-telemetry ingress port. It deliberately does not create an identity
//! provider, database repository, audit backend, session issuer or listener.
//! The telemetry route is absent unless a trusted ingest service is explicitly
//! injected. That service owns device-signature verification, current trust and
//! dual-consent checks, replay/order enforcement and the committing database
//! transaction. This crate never dispatches workloads.
//!
//! The `authenticated_principal` and `consent_anchor` modules expose provider-neutral
//! contracts and test fakes only. The router does not instantiate them as production
//! identity, database-transaction or external-anchor authority.

/// Bounded, opt-in device model/runtime inventory v2 HTTP ingress.
pub mod model_inventory_http;

/// Provider-neutral verified identity and tenant transaction boundary.
pub mod authenticated_principal;
/// Contract for an independently administered monotonic consent-audit anchor.
pub mod consent_anchor;
/// Protected key-provider bridge for operator-session signing and verification.
pub mod protected_session_keys;

use std::future::Future;
use std::pin::Pin;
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
use axum::routing::{get, post};
use axum::Router;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use ujani_enterprise_policy::operator_control_plane::{
    OperatorAuditSink, OperatorControlPlane, OperatorModelTaskMatchRequest,
    OperatorOverviewRepository, OperatorServiceError, OperatorSessionVerifier,
};
use ujani_enterprise_policy::operator_cookie::extract_operator_session_cookie;
use ujani_enterprise_policy::operator_http_contract::{
    decode_model_task_match_request, resolve_route, HttpMethod, OperatorHttpRoute,
    MAX_DEVICE_INGEST_BODY_BYTES, MAX_MODEL_TASK_MATCH_BODY_BYTES,
};
use ujani_enterprise_policy::operator_session_revocation::{
    OperatorSessionRevocationStore, RevocableOperatorSessionVerifier,
};

/// Pending-to-anchored consent authority coordinator.
pub mod consent_authority;
/// Async tenant-scoped transaction contract for customer-hosted persistence.
pub mod tenant_transaction;

pub const OPERATOR_OVERVIEW_PATH: &str = "/api/v1/operator/overview";
pub const OPERATOR_MODEL_TASK_MATCH_PATH: &str = "/api/v1/operator/model-task-match";
pub const OPERATOR_MODEL_TASK_MATCH_BODY_TIMEOUT: Duration = Duration::from_secs(2);
pub const MAX_CONCURRENT_MODEL_TASK_MATCH_CALLS: usize = 8;
pub const MAX_MODEL_TASK_MATCH_RESPONSE_BYTES: usize = 8 * 1024;
pub const DEVICE_TELEMETRY_ROUTE_PATTERN: &str = "/api/v1/devices/{device_id}/telemetry";
pub const DEVICE_TELEMETRY_BODY_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEVICE_TELEMETRY_SERVICE_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_CONCURRENT_OPERATOR_OVERVIEW_CALLS: usize = 16;
/// Bound in-flight telemetry bodies and service futures per router instance.
/// This is defense in depth; the host must also enforce global rate/concurrency limits.
pub const MAX_CONCURRENT_DEVICE_TELEMETRY_INGESTS: usize = 8;
pub const MAX_OPERATOR_OVERVIEW_RESPONSE_BYTES: usize = 1024 * 1024;
pub const MAX_DEVICE_AUTH_HEADER_FIELDS: usize = 8;
pub const MAX_DEVICE_AUTH_HEADER_BYTES: usize = 4 * 1024;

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

/// Async customer-hosted overview service. Implementations must verify the
/// signed session and durable revocation state, derive tenant scope only from
/// that verified principal, and read+append the audit record in one transaction.
/// The future must be cancellation-safe: dropping it on timeout must roll back
/// any uncommitted transaction before its connection is reused.
pub trait AsyncOperatorOverviewService: Send + Sync + 'static {
    fn get_overview_json<'a>(
        &'a self,
        session_token: &'a str,
        now_unix_ms: u64,
    ) -> Pin<Box<dyn Future<Output = Result<String, OperatorServiceError>> + Send + 'a>>;
}

const ASYNC_OPERATOR_OVERVIEW_TIMEOUT: Duration = Duration::from_secs(5);

async fn call_async_operator_overview(
    service: &dyn AsyncOperatorOverviewService,
    session_token: &str,
    now_unix_ms: u64,
    timeout: Duration,
) -> Result<Result<String, OperatorServiceError>, ()> {
    tokio::time::timeout(
        timeout,
        service.get_overview_json(session_token, now_unix_ms),
    )
    .await
    .map_err(|_| ())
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

/// Read-only task-match service port; implementations must derive tenant and role
/// from the verified session, read only that tenant's inventory and durably audit.
pub trait OperatorModelTaskMatchService: Send + Sync + 'static {
    fn match_model_task_json(
        &self,
        session_token: &str,
        request: OperatorModelTaskMatchRequest,
        now_unix_ms: u64,
    ) -> Result<String, OperatorServiceError>;
}

impl<V, S, R, A> OperatorModelTaskMatchService
    for OperatorControlPlane<RevocableOperatorSessionVerifier<V, S>, R, A>
where
    V: OperatorSessionVerifier + 'static,
    S: OperatorSessionRevocationStore + 'static,
    R: OperatorOverviewRepository + 'static,
    A: OperatorAuditSink + 'static,
{
    fn match_model_task_json(
        &self,
        session_token: &str,
        request: OperatorModelTaskMatchRequest,
        now_unix_ms: u64,
    ) -> Result<String, OperatorServiceError> {
        self.match_model_task_request(session_token, &request, now_unix_ms)
            .and_then(|result| {
                result
                    .to_json_v1()
                    .map_err(|_| OperatorServiceError::InvalidOverview)
            })
    }
}
/// The untrusted transport envelope passed to the injected device service.
/// The raw body is unchanged from the bytes received by Axum. Only headers in
/// the reserved x-ujani-device-* namespace are forwarded; the adapter does not
/// define their serialization or treat them as authenticated claims.
#[derive(Debug, Clone)]
pub struct DeviceTelemetryHttpRequest {
    pub device_id: String,
    pub path: String,
    pub device_headers: HeaderMap,
    pub raw_body: Vec<u8>,
    pub received_at_unix_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceTelemetryServiceError {
    Unauthorized,
    Forbidden,
    InvalidRequest,
    Conflict,
    Unavailable,
}

/// Trusted host port for the telemetry transaction.
///
/// Implementations MUST parse an explicit allowlist of device headers, create
/// a SignedDeviceRequest, call the policy crate's
/// authenticate_device_telemetry_request with the exact raw_body, and then
/// call accept_authenticated_device_telemetry_v3 inside a tenant-scoped
/// transaction. The database must recheck active key, organisation approval,
/// current owner consent, replay and monotonic generation/sequence. Return Ok
/// only after the sample and minimal audit receipt commit atomically.
///
/// The future must be cancellation-safe: dropping it on timeout must cancel
/// pending I/O and roll back an uncommitted transaction. Do not detach work or
/// move the commit into an uncancellable blocking task. Never log or persist
/// raw headers/body. No workload, lease or execution permission is created.
pub trait DeviceTelemetryIngestService: Send + Sync + 'static {
    fn ingest<'a>(
        &'a self,
        request: DeviceTelemetryHttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<(), DeviceTelemetryServiceError>> + Send + 'a>>;
}

#[derive(Clone)]
struct AppState {
    service: Option<Arc<dyn OperatorOverviewService>>,
    async_service: Option<Arc<dyn AsyncOperatorOverviewService>>,
    telemetry: Option<Arc<dyn DeviceTelemetryIngestService>>,
    model_task_match: Option<Arc<dyn OperatorModelTaskMatchService>>,
    overview_slots: Arc<Semaphore>,
    telemetry_slots: Arc<Semaphore>,
    model_task_match_slots: Arc<Semaphore>,
}

/// Build the overview-only router. Device telemetry remains unavailable unless
/// the host explicitly injects a trusted ingest service with
/// router_with_device_telemetry.
pub fn router(service: Arc<dyn OperatorOverviewService>) -> Router {
    build_router(
        AppState {
            service: Some(service),
            async_service: None,
            telemetry: None,
            model_task_match: None,
            overview_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_OPERATOR_OVERVIEW_CALLS)),
            telemetry_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_DEVICE_TELEMETRY_INGESTS)),
            model_task_match_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MODEL_TASK_MATCH_CALLS)),
        },
        false,
    )
}

/// Build an overview router backed by an async, cancellation-safe service.
/// This is the preferred host port for a real async PostgreSQL transaction adapter.
pub fn router_with_async_overview_service(
    service: Arc<dyn AsyncOperatorOverviewService>,
) -> Router {
    build_router(
        AppState {
            service: None,
            async_service: Some(service),
            telemetry: None,
            model_task_match: None,
            overview_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_OPERATOR_OVERVIEW_CALLS)),
            telemetry_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_DEVICE_TELEMETRY_INGESTS)),
            model_task_match_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MODEL_TASK_MATCH_CALLS)),
        },
        false,
    )
}

/// Build one router that composes the async authenticated operator boundary with
/// an explicitly injected device-telemetry transaction service. This lets a host
/// expose both read-only operator visibility and signed telemetry ingestion without
/// falling back to the synchronous overview adapter. Identity, persistence, audit,
/// TLS and key custody remain customer-hosted dependencies.
pub fn router_with_async_overview_and_device_telemetry(
    overview: Arc<dyn AsyncOperatorOverviewService>,
    telemetry: Arc<dyn DeviceTelemetryIngestService>,
) -> Router {
    build_router(
        AppState {
            service: None,
            async_service: Some(overview),
            telemetry: Some(telemetry),
            model_task_match: None,
            overview_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_OPERATOR_OVERVIEW_CALLS)),
            telemetry_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_DEVICE_TELEMETRY_INGESTS)),
            model_task_match_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MODEL_TASK_MATCH_CALLS)),
        },
        true,
    )
}

/// Build the router with an explicitly supplied device-telemetry transaction
/// service. This does not make the crate a deployable server: the caller must
/// still provide trusted identity, database, audit, TLS and key-custody
/// adapters before exposing it.
pub fn router_with_device_telemetry(
    service: Arc<dyn OperatorOverviewService>,
    telemetry: Arc<dyn DeviceTelemetryIngestService>,
) -> Router {
    build_router(
        AppState {
            service: Some(service),
            async_service: None,
            telemetry: Some(telemetry),
            model_task_match: None,
            overview_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_OPERATOR_OVERVIEW_CALLS)),
            telemetry_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_DEVICE_TELEMETRY_INGESTS)),
            model_task_match_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MODEL_TASK_MATCH_CALLS)),
        },
        true,
    )
}

fn build_router(state: AppState, enable_telemetry: bool) -> Router {
    let mut app = Router::new().route(OPERATOR_OVERVIEW_PATH, get(operator_overview));
    if state.model_task_match.is_some() {
        app = app.route(
            OPERATOR_MODEL_TASK_MATCH_PATH,
            post(operator_model_task_match),
        );
    }
    if enable_telemetry {
        app = app.route(DEVICE_TELEMETRY_ROUTE_PATTERN, post(device_telemetry));
    }
    app.fallback(not_found)
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

/// Enable the read-only model-match endpoint only when a trusted service is injected.
pub fn router_with_model_task_match(
    service: Arc<dyn OperatorOverviewService>,
    model_task_match: Arc<dyn OperatorModelTaskMatchService>,
) -> Router {
    let state = AppState {
        service: Some(service),
        async_service: None,
        telemetry: None,
        model_task_match: Some(model_task_match),
        overview_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_OPERATOR_OVERVIEW_CALLS)),
        telemetry_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_DEVICE_TELEMETRY_INGESTS)),
        model_task_match_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MODEL_TASK_MATCH_CALLS)),
    };
    build_router(state, false)
}

/// Enable both signed device telemetry ingress and advisory model matching only
/// when the host injects both trusted, tenant-scoped services.
pub fn router_with_device_telemetry_and_model_task_match(
    service: Arc<dyn OperatorOverviewService>,
    telemetry: Arc<dyn DeviceTelemetryIngestService>,
    model_task_match: Arc<dyn OperatorModelTaskMatchService>,
) -> Router {
    let state = AppState {
        service: Some(service),
        async_service: None,
        telemetry: Some(telemetry),
        model_task_match: Some(model_task_match),
        overview_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_OPERATOR_OVERVIEW_CALLS)),
        telemetry_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_DEVICE_TELEMETRY_INGESTS)),
        model_task_match_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MODEL_TASK_MATCH_CALLS)),
    };
    build_router(state, true)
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
    // `spawn_blocking` work cannot be aborted once it starts. Admit only a
    // bounded number of authenticated overview calls so slow repositories or
    // audit sinks cannot enqueue unbounded blocking work in Tokio's pool.
    let permit = match state.overview_slots.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"service_unavailable"}"#,
            );
        }
    };
    let session_token = session_token.to_owned();

    if let Some(service) = state.async_service.as_ref().cloned() {
        let result = call_async_operator_overview(
            service.as_ref(),
            &session_token,
            now_unix_ms,
            ASYNC_OPERATOR_OVERVIEW_TIMEOUT,
        )
        .await;
        drop(permit);
        return match result {
            Ok(Ok(body)) if body.len() <= MAX_OPERATOR_OVERVIEW_RESPONSE_BYTES => {
                json_response(StatusCode::OK, body)
            }
            Ok(Ok(_)) => json_response(StatusCode::BAD_GATEWAY, r#"{"error":"invalid_response"}"#),
            Ok(Err(OperatorServiceError::Unauthorized)) => {
                json_response(StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#)
            }
            Ok(Err(_)) | Err(_) => json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"service_unavailable"}"#,
            ),
        };
    }

    let Some(service) = state.service.as_ref().cloned() else {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"service_unavailable"}"#,
        );
    };
    match tokio::task::spawn_blocking(move || {
        let _permit: OwnedSemaphorePermit = permit;
        service.get_overview_json(&session_token, now_unix_ms)
    })
    .await
    {
        Ok(Ok(body)) if body.len() <= MAX_OPERATOR_OVERVIEW_RESPONSE_BYTES => {
            json_response(StatusCode::OK, body)
        }
        Ok(Ok(_)) => json_response(StatusCode::BAD_GATEWAY, r#"{"error":"invalid_response"}"#),
        Ok(Err(OperatorServiceError::Unauthorized)) => {
            json_response(StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#)
        }
        Ok(Err(_)) | Err(_) => json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"service_unavailable"}"#,
        ),
    }
}

async fn operator_model_task_match(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    request: Request,
) -> Response {
    if uri.query().is_some() {
        return json_response(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#);
    }
    let Some(contract) = resolve_route(HttpMethod::Post, uri.path()) else {
        return json_response(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#);
    };
    if contract.route != OperatorHttpRoute::OperatorModelTaskMatch
        || contract.max_body_bytes != MAX_MODEL_TASK_MATCH_BODY_BYTES
    {
        return json_response(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#);
    }
    let Some(service) = state.model_task_match.as_ref().cloned() else {
        return json_response(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#);
    };
    let (parts, body) = request.into_parts();
    if is_cross_site_browser_request(&parts.headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            r#"{"error":"cross_origin_request_rejected"}"#,
        );
    }
    if !is_json_content_type(&parts.headers) {
        return json_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            r#"{"error":"unsupported_media_type"}"#,
        );
    }
    let declared = match declared_content_length(&parts.headers) {
        Ok(value) => value,
        Err(()) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                r#"{"error":"invalid_request_framing"}"#,
            )
        }
    };
    if declared.is_some_and(|length| length > contract.max_body_bytes) {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            r#"{"error":"request_body_too_large"}"#,
        );
    }
    let raw = match tokio::time::timeout(
        OPERATOR_MODEL_TASK_MATCH_BODY_TIMEOUT,
        to_bytes(body, contract.max_body_bytes),
    )
    .await
    {
        Ok(Ok(bytes)) if !bytes.is_empty() => bytes,
        Ok(Ok(_)) => {
            return json_response(StatusCode::BAD_REQUEST, r#"{"error":"empty_request_body"}"#)
        }
        Ok(Err(_)) => {
            return json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                r#"{"error":"request_body_too_large_or_invalid"}"#,
            )
        }
        Err(_) => {
            return json_response(
                StatusCode::REQUEST_TIMEOUT,
                r#"{"error":"request_body_timeout"}"#,
            )
        }
    };
    let match_request = match decode_model_task_match_request(&raw) {
        Ok(value) => value,
        Err(_) => return json_response(StatusCode::BAD_REQUEST, r#"{"error":"invalid_request"}"#),
    };
    let cookies: Result<Vec<&str>, _> = parts
        .headers
        .get_all(COOKIE)
        .iter()
        .map(HeaderValue::to_str)
        .collect();
    let Ok(cookies) = cookies else {
        return json_response(StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#);
    };
    let Ok(token) = extract_operator_session_cookie(&cookies) else {
        return json_response(StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#);
    };
    let Some(now) = current_unix_time_ms() else {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"service_unavailable"}"#,
        );
    };
    let permit = match state.model_task_match_slots.clone().try_acquire_owned() {
        Ok(value) => value,
        Err(_) => {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"service_unavailable"}"#,
            )
        }
    };
    let token = token.to_owned();
    match tokio::task::spawn_blocking(move || {
        let _permit: OwnedSemaphorePermit = permit;
        service.match_model_task_json(&token, match_request, now)
    })
    .await
    {
        Ok(Ok(body)) if body.len() <= MAX_MODEL_TASK_MATCH_RESPONSE_BYTES => {
            json_response(StatusCode::OK, body)
        }
        Ok(Ok(_)) => json_response(StatusCode::BAD_GATEWAY, r#"{"error":"invalid_response"}"#),
        Ok(Err(error)) => {
            let status = StatusCode::from_u16(
                ujani_enterprise_policy::operator_http_contract::service_error_status(error),
            )
            .unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
            json_response(status, r#"{"error":"request_unavailable"}"#)
        }
        Err(_) => json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"service_unavailable"}"#,
        ),
    }
}

async fn device_telemetry(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    request: Request,
) -> Response {
    if uri.query().is_some() {
        return json_response(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#);
    }

    let Some(contract) = resolve_route(HttpMethod::Post, uri.path()) else {
        return json_response(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#);
    };
    if contract.route != OperatorHttpRoute::DeviceTelemetry
        || contract.max_body_bytes != MAX_DEVICE_INGEST_BODY_BYTES
    {
        return json_response(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#);
    }
    let Some(service) = state.telemetry.as_ref().cloned() else {
        return json_response(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#);
    };

    let (parts, body) = request.into_parts();
    if is_cross_site_browser_request(&parts.headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            r#"{"error":"cross_origin_request_rejected"}"#,
        );
    }
    if !is_json_content_type(&parts.headers) {
        return json_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            r#"{"error":"unsupported_media_type"}"#,
        );
    }

    let declared_length = match declared_content_length(&parts.headers) {
        Ok(length) => length,
        Err(()) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                r#"{"error":"invalid_request_framing"}"#,
            );
        }
    };
    if declared_length.is_some_and(|length| length > contract.max_body_bytes) {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            r#"{"error":"request_body_too_large"}"#,
        );
    }

    // Reject malformed authentication envelopes before buffering a body, then
    // admit only a bounded number of requests into body-read and service work.
    let Some(device_headers) = extract_device_auth_headers(&parts.headers) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            r#"{"error":"invalid_device_auth_headers"}"#,
        );
    };
    let device_id = uri.path().split('/').nth(4).unwrap_or_default().to_owned();
    let _telemetry_permit = match state.telemetry_slots.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"service_unavailable"}"#,
            );
        }
    };

    let raw_body = match tokio::time::timeout(
        DEVICE_TELEMETRY_BODY_TIMEOUT,
        to_bytes(body, contract.max_body_bytes),
    )
    .await
    {
        Ok(Ok(bytes)) if !bytes.is_empty() => bytes.to_vec(),
        Ok(Ok(_)) => {
            return json_response(StatusCode::BAD_REQUEST, r#"{"error":"empty_request_body"}"#);
        }
        Ok(Err(_)) => {
            return json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                r#"{"error":"request_body_too_large_or_invalid"}"#,
            );
        }
        Err(_) => {
            return json_response(
                StatusCode::REQUEST_TIMEOUT,
                r#"{"error":"request_body_timeout"}"#,
            );
        }
    };

    let Some(received_at_unix_ms) = current_unix_time_ms() else {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"service_unavailable"}"#,
        );
    };
    let service_request = DeviceTelemetryHttpRequest {
        device_id,
        path: uri.path().to_owned(),
        device_headers,
        raw_body,
        received_at_unix_ms,
    };

    match tokio::time::timeout(
        DEVICE_TELEMETRY_SERVICE_TIMEOUT,
        service.ingest(service_request),
    )
    .await
    {
        Ok(Ok(())) => empty_response(StatusCode::NO_CONTENT),
        Ok(Err(error)) => device_telemetry_error_response(error),
        Err(_) => json_response(
            StatusCode::GATEWAY_TIMEOUT,
            r#"{"error":"service_timeout"}"#,
        ),
    }
}

async fn not_found() -> Response {
    json_response(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#)
}

/// Apply response protections to every route, including errors and fallback responses.
/// HSTS is intentionally configured by the trusted TLS terminator, not here: this
/// adapter may also run behind a reverse proxy or in local integration tests, and
/// must not claim transport security before the host has actually enforced HTTPS.
async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    let _ = headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let _ = headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    let _ = headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    // Defense in depth for legacy user agents; CSP frame-ancestors remains authoritative.
    let _ = headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    let _ = headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    let _ = headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static("default-src 'none'; base-uri 'none'; object-src 'none'; form-action 'none'; frame-ancestors 'none'"),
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

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    let Some(value) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(value) = value.to_str() else {
        return false;
    };
    let mut parameters = value.split(';');
    if !parameters
        .next()
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case("application/json")
    {
        return false;
    }
    parameters.all(|parameter| parameter.trim().eq_ignore_ascii_case("charset=utf-8"))
}

fn declared_content_length(headers: &HeaderMap) -> Result<Option<usize>, ()> {
    let mut values = headers.get_all(CONTENT_LENGTH).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() || headers.contains_key(TRANSFER_ENCODING) {
        return Err(());
    }
    let value = value.to_str().map_err(|_| ())?;
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    value.parse::<usize>().map(Some).map_err(|_| ())
}

const DEVICE_AUTH_HEADER_ALLOWLIST: [&str; 2] =
    ["x-ujani-device-key-id", "x-ujani-device-signature"];

fn extract_device_auth_headers(headers: &HeaderMap) -> Option<HeaderMap> {
    let mut selected = HeaderMap::new();
    let mut field_count = 0usize;
    let mut byte_count = 0usize;
    for name in headers.keys() {
        let name_text = name.as_str();
        if !name_text.starts_with("x-ujani-device-") {
            continue;
        }
        // A reserved prefix is not an authentication allowlist. Unknown
        // device-prefixed fields must never cross into the trusted service.
        if !DEVICE_AUTH_HEADER_ALLOWLIST.contains(&name_text) {
            return None;
        }
        let mut values = headers.get_all(name).iter();
        let value = values.next()?;
        // Authentication fields are singular. Reject duplicates instead of
        // letting different proxies or parsers disagree about first/last value.
        if values.next().is_some() {
            return None;
        }
        // The downstream cryptographic verifier owns signature decoding and
        // verification, but the HTTP boundary rejects empty, whitespace-only,
        // control-bearing or non-ASCII envelopes before buffering the body.
        let text = value.to_str().ok()?;
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_graphic()) {
            return None;
        }
        field_count = field_count.checked_add(1)?;
        byte_count = byte_count
            .checked_add(name_text.len())?
            .checked_add(value.as_bytes().len())?;
        if field_count > MAX_DEVICE_AUTH_HEADER_FIELDS || byte_count > MAX_DEVICE_AUTH_HEADER_BYTES
        {
            return None;
        }
        let _ = selected.append(name.clone(), value.clone());
    }
    // Both authentication fields are mandatory. An incomplete envelope must
    // not reach the trusted ingest service.
    if field_count != DEVICE_AUTH_HEADER_ALLOWLIST.len()
        || DEVICE_AUTH_HEADER_ALLOWLIST
            .iter()
            .any(|required| !selected.contains_key(*required))
    {
        return None;
    }
    Some(selected)
}

fn empty_response(status: StatusCode) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

fn device_telemetry_error_response(error: DeviceTelemetryServiceError) -> Response {
    match error {
        DeviceTelemetryServiceError::Unauthorized => {
            json_response(StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#)
        }
        DeviceTelemetryServiceError::Forbidden => {
            json_response(StatusCode::FORBIDDEN, r#"{"error":"forbidden"}"#)
        }
        DeviceTelemetryServiceError::InvalidRequest => {
            json_response(StatusCode::BAD_REQUEST, r#"{"error":"invalid_request"}"#)
        }
        DeviceTelemetryServiceError::Conflict => {
            json_response(StatusCode::CONFLICT, r#"{"error":"conflict"}"#)
        }
        DeviceTelemetryServiceError::Unavailable => json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"service_unavailable"}"#,
        ),
    }
}

fn current_unix_time_ms() -> Option<u64> {
    let duration = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    u64::try_from(duration.as_millis()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{Method, Request as HttpRequest};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex};
    use tower::ServiceExt;

    struct CapturedTelemetryRequest {
        device_id: String,
        path: String,
        body: Vec<u8>,
        headers: HeaderMap,
    }

    struct MockTelemetryService {
        calls: AtomicUsize,
        error: Option<DeviceTelemetryServiceError>,
        captured: Mutex<Option<CapturedTelemetryRequest>>,
    }

    impl MockTelemetryService {
        fn success() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                error: None,
                captured: Mutex::new(None),
            }
        }

        fn failing(error: DeviceTelemetryServiceError) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                error: Some(error),
                captured: Mutex::new(None),
            }
        }
    }

    impl DeviceTelemetryIngestService for MockTelemetryService {
        fn ingest<'a>(
            &'a self,
            request: DeviceTelemetryHttpRequest,
        ) -> Pin<Box<dyn Future<Output = Result<(), DeviceTelemetryServiceError>> + Send + 'a>>
        {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let mut captured = self.captured.lock().expect("test capture mutex");
                *captured = Some(CapturedTelemetryRequest {
                    device_id: request.device_id,
                    path: request.path,
                    body: request.raw_body,
                    headers: request.device_headers,
                });
                match self.error {
                    Some(error) => Err(error),
                    None => Ok(()),
                }
            })
        }
    }

    struct PendingTelemetryService {
        dropped: Arc<AtomicBool>,
        calls: Arc<AtomicUsize>,
    }

    struct DropSignal(Arc<AtomicBool>);

    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    impl DeviceTelemetryIngestService for PendingTelemetryService {
        fn ingest<'a>(
            &'a self,
            _request: DeviceTelemetryHttpRequest,
        ) -> Pin<Box<dyn Future<Output = Result<(), DeviceTelemetryServiceError>> + Send + 'a>>
        {
            let dropped = Arc::clone(&self.dropped);
            let calls = Arc::clone(&self.calls);
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                let _signal = DropSignal(dropped);
                std::future::pending::<Result<(), DeviceTelemetryServiceError>>().await
            })
        }
    }

    fn telemetry_request(body: Vec<u8>) -> HttpRequest<Body> {
        let mut request = HttpRequest::builder()
            .method(Method::POST)
            .uri("/api/v1/devices/device-01/telemetry")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap();
        let _ = request.headers_mut().insert(
            HeaderName::from_static("x-ujani-device-key-id"),
            HeaderValue::from_static("device-key-01"),
        );
        let _ = request.headers_mut().insert(
            HeaderName::from_static("x-ujani-device-signature"),
            HeaderValue::from_static("opaque-test-value"),
        );
        request
    }

    #[tokio::test]
    async fn default_router_does_not_register_device_telemetry_ingress() {
        let service = Arc::new(MockService::success());
        let response = router(service.clone())
            .oneshot(telemetry_request(br#"{"schema_version":2}"#.to_vec()))
            .await
            .expect("default router should return a response for an unknown route");

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            service.calls.load(Ordering::SeqCst),
            0,
            "a telemetry request must not reach the read-only overview service"
        );
    }

    #[tokio::test]
    async fn telemetry_ingress_is_opt_in_and_preserves_the_exact_bounded_body() {
        let telemetry = Arc::new(MockTelemetryService::success());
        let raw_body = br#"{"schema_version":2,"device_id":"device-01"}"#.to_vec();
        let mut request = telemetry_request(raw_body.clone());
        let _ = request.headers_mut().insert(
            COOKIE,
            HeaderValue::from_static("__Host-ujani_operator_session=must-not-forward"),
        );

        let response =
            router_with_device_telemetry(Arc::new(MockService::success()), telemetry.clone())
                .oneshot(request)
                .await
                .unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(telemetry.calls.load(Ordering::SeqCst), 1);
        let captured = telemetry.captured.lock().unwrap();
        let captured = captured.as_ref().unwrap();
        assert_eq!(captured.device_id, "device-01");
        assert_eq!(captured.path, "/api/v1/devices/device-01/telemetry");
        assert_eq!(captured.body, raw_body);
        assert_eq!(
            captured.headers.get("x-ujani-device-signature").unwrap(),
            "opaque-test-value"
        );
        assert!(captured.headers.get(COOKIE).is_none());
    }

    #[tokio::test]
    async fn telemetry_ingress_rejects_query_and_cross_site_requests_before_dispatch() {
        let telemetry = Arc::new(MockTelemetryService::success());
        let query =
            router_with_device_telemetry(Arc::new(MockService::success()), telemetry.clone())
                .oneshot(request(
                    Method::POST,
                    "/api/v1/devices/device-01/telemetry?tenant=tenant-b",
                ))
                .await
                .unwrap();
        assert_eq!(query.status(), StatusCode::NOT_FOUND);

        let mut cross_site = telemetry_request(br#"{"schema_version":2}"#.to_vec());
        let _ = cross_site.headers_mut().insert(
            HeaderName::from_static("sec-fetch-site"),
            HeaderValue::from_static("cross-site"),
        );
        let response =
            router_with_device_telemetry(Arc::new(MockService::success()), telemetry.clone())
                .oneshot(cross_site)
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(telemetry.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn telemetry_ingress_rejects_oversized_or_non_json_requests_before_dispatch() {
        let telemetry = Arc::new(MockTelemetryService::success());
        let mut oversized = telemetry_request(vec![b'x'; MAX_DEVICE_INGEST_BODY_BYTES + 1]);
        let _ = oversized.headers_mut().insert(
            CONTENT_LENGTH,
            HeaderValue::from_str(&(MAX_DEVICE_INGEST_BODY_BYTES + 1).to_string()).unwrap(),
        );
        let response =
            router_with_device_telemetry(Arc::new(MockService::success()), telemetry.clone())
                .oneshot(oversized)
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // A streaming/chunked body without Content-Length is still bounded by
        // Axum's limited body reader before the service is invoked.
        let unframed_oversized = telemetry_request(vec![b'x'; MAX_DEVICE_INGEST_BODY_BYTES + 1]);
        let response =
            router_with_device_telemetry(Arc::new(MockService::success()), telemetry.clone())
                .oneshot(unframed_oversized)
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let mut wrong_type = telemetry_request(br#"{"schema_version":2}"#.to_vec());
        let _ = wrong_type
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        let response =
            router_with_device_telemetry(Arc::new(MockService::success()), telemetry.clone())
                .oneshot(wrong_type)
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(telemetry.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn telemetry_ingress_bounds_device_auth_header_fields_and_bytes_before_dispatch() {
        let telemetry = Arc::new(MockTelemetryService::success());
        let mut too_many = telemetry_request(br#"{"schema_version":2}"#.to_vec());
        for index in 0..=MAX_DEVICE_AUTH_HEADER_FIELDS {
            let name =
                HeaderName::from_bytes(format!("x-ujani-device-extra-{index}").as_bytes()).unwrap();
            let _ = too_many
                .headers_mut()
                .insert(name, HeaderValue::from_static("v"));
        }
        let response =
            router_with_device_telemetry(Arc::new(MockService::success()), telemetry.clone())
                .oneshot(too_many)
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let mut too_large = telemetry_request(br#"{"schema_version":2}"#.to_vec());
        let _ = too_large.headers_mut().insert(
            HeaderName::from_static("x-ujani-device-signature"),
            HeaderValue::from_bytes(&vec![b'a'; MAX_DEVICE_AUTH_HEADER_BYTES]).unwrap(),
        );
        let response =
            router_with_device_telemetry(Arc::new(MockService::success()), telemetry.clone())
                .oneshot(too_large)
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(telemetry.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn telemetry_ingress_rejects_missing_device_auth_headers_before_dispatch() {
        let telemetry = Arc::new(MockTelemetryService::success());
        let request = HttpRequest::builder()
            .method(Method::POST)
            .uri("/api/v1/devices/device-01/telemetry")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(br#"{"schema_version":2}"#.to_vec()))
            .unwrap();

        let response =
            router_with_device_telemetry(Arc::new(MockService::success()), telemetry.clone())
                .oneshot(request)
                .await
                .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(telemetry.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn telemetry_ingress_does_not_forward_caller_tenant_or_role_hints() {
        let telemetry = Arc::new(MockTelemetryService::success());
        let mut request = telemetry_request(br#"{"schema_version":2}"#.to_vec());
        request
            .headers_mut()
            .insert("x-tenant-id", HeaderValue::from_static("attacker-tenant"));
        request
            .headers_mut()
            .insert("x-operator-role", HeaderValue::from_static("administrator"));
        request
            .headers_mut()
            .insert("x-user-id", HeaderValue::from_static("attacker-user"));
        request.headers_mut().insert(
            "x-ujani-device-key-id",
            HeaderValue::from_static("device-key-01"),
        );

        let response =
            router_with_device_telemetry(Arc::new(MockService::success()), telemetry.clone())
                .oneshot(request)
                .await
                .unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(telemetry.calls.load(Ordering::SeqCst), 1);
        let captured = telemetry.captured.lock().unwrap();
        let headers = &captured.as_ref().expect("ingest request captured").headers;
        assert_eq!(headers.len(), 2);
        assert!(headers.contains_key("x-ujani-device-key-id"));
        assert!(headers.contains_key("x-ujani-device-signature"));
        assert!(headers.get("x-tenant-id").is_none());
        assert!(headers.get("x-operator-role").is_none());
        assert!(headers.get("x-user-id").is_none());
    }

    #[tokio::test]
    async fn telemetry_ingress_rejects_unknown_or_incomplete_device_auth_headers() {
        let telemetry = Arc::new(MockTelemetryService::success());

        let mut unknown = telemetry_request(br#"{"schema_version":2}"#.to_vec());
        unknown.headers_mut().insert(
            "x-ujani-device-debug",
            HeaderValue::from_static("must-not-forward"),
        );
        let response =
            router_with_device_telemetry(Arc::new(MockService::success()), telemetry.clone())
                .oneshot(unknown)
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(telemetry.calls.load(Ordering::SeqCst), 0);

        let mut missing_key_id = telemetry_request(br#"{"schema_version":2}"#.to_vec());
        missing_key_id.headers_mut().remove("x-ujani-device-key-id");
        let response =
            router_with_device_telemetry(Arc::new(MockService::success()), telemetry.clone())
                .oneshot(missing_key_id)
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(telemetry.calls.load(Ordering::SeqCst), 0);

        let mut missing_signature = telemetry_request(br#"{"schema_version":2}"#.to_vec());
        missing_signature
            .headers_mut()
            .remove("x-ujani-device-signature");
        let response =
            router_with_device_telemetry(Arc::new(MockService::success()), telemetry.clone())
                .oneshot(missing_signature)
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            telemetry.calls.load(Ordering::SeqCst),
            0,
            "missing signature must be rejected before trusted-service dispatch"
        );

        for (header, value) in [
            ("x-ujani-device-key-id", ""),
            ("x-ujani-device-key-id", " "),
            ("x-ujani-device-signature", ""),
            ("x-ujani-device-signature", "  "),
        ] {
            let mut invalid = telemetry_request(br#"{"schema_version":2}"#.to_vec());
            invalid
                .headers_mut()
                .insert(header, HeaderValue::from_static(value));
            let response =
                router_with_device_telemetry(Arc::new(MockService::success()), telemetry.clone())
                    .oneshot(invalid)
                    .await
                    .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(telemetry.calls.load(Ordering::SeqCst), 0);
        }

        let mut non_ascii = telemetry_request(br#"{"schema_version":2}"#.to_vec());
        non_ascii.headers_mut().insert(
            "x-ujani-device-signature",
            HeaderValue::from_bytes(&[0xff]).unwrap(),
        );
        let response =
            router_with_device_telemetry(Arc::new(MockService::success()), telemetry.clone())
                .oneshot(non_ascii)
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(telemetry.calls.load(Ordering::SeqCst), 0);

        let oversized_key_id = "k".repeat(MAX_DEVICE_AUTH_HEADER_BYTES);
        let mut oversized_key = telemetry_request(br#"{\"schema_version\":2}"#.to_vec());
        oversized_key.headers_mut().insert(
            "x-ujani-device-key-id",
            HeaderValue::from_str(&oversized_key_id).unwrap(),
        );
        let response =
            router_with_device_telemetry(Arc::new(MockService::success()), telemetry.clone())
                .oneshot(oversized_key)
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            telemetry.calls.load(Ordering::SeqCst),
            0,
            "oversized device key identifiers must be rejected before dispatch"
        );

        let oversized_signature = "a".repeat(MAX_DEVICE_AUTH_HEADER_BYTES);
        let mut oversized = telemetry_request(br#"{\"schema_version\":2}"#.to_vec());
        oversized.headers_mut().insert(
            "x-ujani-device-signature",
            HeaderValue::from_str(&oversized_signature).unwrap(),
        );
        let response =
            router_with_device_telemetry(Arc::new(MockService::success()), telemetry.clone())
                .oneshot(oversized)
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            telemetry.calls.load(Ordering::SeqCst),
            0,
            "oversized device authentication headers must be rejected before dispatch"
        );
    }

    #[tokio::test]
    async fn telemetry_ingress_rejects_duplicate_device_auth_headers_before_dispatch() {
        let telemetry = Arc::new(MockTelemetryService::success());

        let mut duplicate_key_id = telemetry_request(br#"{"schema_version":2}"#.to_vec());
        let _ = duplicate_key_id.headers_mut().append(
            HeaderName::from_static("x-ujani-device-key-id"),
            HeaderValue::from_static("second-key-id"),
        );
        let response =
            router_with_device_telemetry(Arc::new(MockService::success()), telemetry.clone())
                .oneshot(duplicate_key_id)
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            telemetry.calls.load(Ordering::SeqCst),
            0,
            "duplicate key IDs must be rejected before trusted-service dispatch"
        );

        let mut duplicate_signature = telemetry_request(br#"{"schema_version":2}"#.to_vec());
        let _ = duplicate_signature.headers_mut().append(
            HeaderName::from_static("x-ujani-device-signature"),
            HeaderValue::from_static("second-signature"),
        );
        let response =
            router_with_device_telemetry(Arc::new(MockService::success()), telemetry.clone())
                .oneshot(duplicate_signature)
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            telemetry.calls.load(Ordering::SeqCst),
            0,
            "duplicate signatures must be rejected before trusted-service dispatch"
        );
    }

    #[tokio::test]
    async fn telemetry_ingress_rejects_control_bytes_in_device_auth_headers_before_dispatch() {
        let telemetry = Arc::new(MockTelemetryService::success());

        for (header, value) in [
            ("x-ujani-device-key-id", b"device\tkey".as_slice()),
            ("x-ujani-device-signature", b"signature\tvalue".as_slice()),
        ] {
            let mut request = telemetry_request(br#"{"schema_version":2}"#.to_vec());
            request
                .headers_mut()
                .insert(header, HeaderValue::from_bytes(value).unwrap());
            let response =
                router_with_device_telemetry(Arc::new(MockService::success()), telemetry.clone())
                    .oneshot(request)
                    .await
                    .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(
                telemetry.calls.load(Ordering::SeqCst),
                0,
                "control-bearing device authentication headers must be rejected before dispatch"
            );
        }
    }

    #[tokio::test]
    async fn telemetry_ingress_maps_service_failures_to_generic_statuses() {
        let telemetry = Arc::new(MockTelemetryService::failing(
            DeviceTelemetryServiceError::Conflict,
        ));
        let response = router_with_device_telemetry(Arc::new(MockService::success()), telemetry)
            .oneshot(telemetry_request(br#"{"schema_version":2}"#.to_vec()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(body.as_ref(), br#"{"error":"conflict"}"#);
    }

    #[tokio::test]
    async fn telemetry_service_timeout_drops_the_pending_service_future() {
        let dropped = Arc::new(AtomicBool::new(false));
        let telemetry = Arc::new(PendingTelemetryService {
            dropped: dropped.clone(),
            calls: Arc::new(AtomicUsize::new(0)),
        });
        let response = router_with_device_telemetry(Arc::new(MockService::success()), telemetry)
            .oneshot(telemetry_request(br#"{"schema_version":2}"#.to_vec()))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn telemetry_ingress_rejects_over_capacity_before_dispatch() {
        let dropped = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let telemetry = Arc::new(PendingTelemetryService {
            dropped: dropped.clone(),
            calls: calls.clone(),
        });
        let app = router_with_device_telemetry(Arc::new(MockService::success()), telemetry);

        let mut requests = Vec::new();
        for _ in 0..MAX_CONCURRENT_DEVICE_TELEMETRY_INGESTS {
            let app = app.clone();
            requests.push(tokio::spawn(async move {
                app.oneshot(telemetry_request(br#"{"schema_version":2}"#.to_vec()))
                    .await
                    .unwrap()
            }));
        }

        tokio::time::timeout(Duration::from_secs(2), async {
            while calls.load(Ordering::SeqCst) < MAX_CONCURRENT_DEVICE_TELEMETRY_INGESTS {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("all admitted telemetry requests should reach the pending service");

        let rejected = app
            .clone()
            .oneshot(telemetry_request(br#"{"schema_version":2}"#.to_vec()))
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            MAX_CONCURRENT_DEVICE_TELEMETRY_INGESTS
        );

        for request in requests {
            request.abort();
            let _ = request.await;
        }
        assert!(dropped.load(Ordering::SeqCst));

        // Cancellation must release the admission permits, not merely drop the
        // service futures. A subsequent request must be admitted immediately.
        let next_app = app.clone();
        let next = tokio::spawn(async move {
            next_app
                .oneshot(telemetry_request(br#"{"schema_version":2}"#.to_vec()))
                .await
                .unwrap()
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while calls.load(Ordering::SeqCst) <= MAX_CONCURRENT_DEVICE_TELEMETRY_INGESTS {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a new request should acquire a permit after cancellation");
        next.abort();
        let _ = next.await;
    }

    #[tokio::test]
    async fn overview_only_router_does_not_expose_device_telemetry() {
        let response = router(Arc::new(MockService::success()))
            .oneshot(telemetry_request(br#"{"schema_version":2}"#.to_vec()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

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

    struct BlockingOverviewService {
        calls: AtomicUsize,
        entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
        release: Arc<(Mutex<bool>, Condvar)>,
    }

    impl OperatorOverviewService for BlockingOverviewService {
        fn get_overview_json(
            &self,
            _session_token: &str,
            _now_unix_ms: u64,
        ) -> Result<String, OperatorServiceError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(entered) = self.entered.lock().expect("entered mutex").take() {
                let _ = entered.send(());
            }
            let (released, condition) = &*self.release;
            let mut released = released.lock().expect("release mutex");
            while !*released {
                released = condition.wait(released).expect("release condition");
            }
            Ok(r#"{"schema_version":1,"tenant_id":"tenant-a"}"#.to_string())
        }
    }

    struct OversizedOverviewService;

    impl OperatorOverviewService for OversizedOverviewService {
        fn get_overview_json(
            &self,
            _session_token: &str,
            _now_unix_ms: u64,
        ) -> Result<String, OperatorServiceError> {
            Ok("x".repeat(MAX_OPERATOR_OVERVIEW_RESPONSE_BYTES + 1))
        }
    }

    struct PanicOnceOverviewService {
        should_panic: AtomicBool,
        calls: AtomicUsize,
    }

    impl OperatorOverviewService for PanicOnceOverviewService {
        fn get_overview_json(
            &self,
            _session_token: &str,
            _now_unix_ms: u64,
        ) -> Result<String, OperatorServiceError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.should_panic.swap(false, Ordering::SeqCst) {
                panic!("intentional test panic to verify semaphore permit release");
            }
            Ok(r#"{"schema_version":1,"tenant_id":"tenant-a"}"#.to_string())
        }
    }

    fn valid_cookie() -> String {
        format!("__Host-ujani_operator_session=01020304.{}", "ab".repeat(32))
    }

    struct MockModelTaskMatchService {
        calls: AtomicUsize,
        response: String,
    }
    impl OperatorModelTaskMatchService for MockModelTaskMatchService {
        fn match_model_task_json(
            &self,
            _token: &str,
            request: OperatorModelTaskMatchRequest,
            _now: u64,
        ) -> Result<String, OperatorServiceError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if request.device_id != "device-01" {
                return Err(OperatorServiceError::ModelInventoryUnavailable);
            }
            Ok(self.response.clone())
        }
    }
    fn task_match_request(body: &[u8]) -> HttpRequest<Body> {
        HttpRequest::builder()
            .method(Method::POST)
            .uri(OPERATOR_MODEL_TASK_MATCH_PATH)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_vec()))
            .unwrap()
    }
    fn mock_task_match_service() -> Arc<MockModelTaskMatchService> {
        Arc::new(MockModelTaskMatchService {
            calls: AtomicUsize::new(0),
            response: r#"{"schema_version":1,"device_id":"device-01","inventory_generated_at_unix_ms":1000,"matched_at_unix_ms":1001,"result":{"model_ref":"qwen2.5:7b","status":"unknown","reasons":["evidence_confidence_not_verified"],"evidence_confidence":"reported"}}"#.into(),
        })
    }
    fn request(method: Method, uri: &str) -> HttpRequest<Body> {
        HttpRequest::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn default_router_keeps_model_task_match_endpoint_disabled() {
        let overview = Arc::new(MockService::success());
        let response = router(overview.clone()).oneshot(task_match_request(br#"{"device_id":"device-01","model_ref":"qwen2.5:7b","requirements":{"required_capabilities":["chat"]}}"#)).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(overview.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn opted_in_task_match_route_requires_session_before_service_dispatch() {
        let overview = Arc::new(MockService::success());
        let matcher = mock_task_match_service();
        let app = router_with_model_task_match(overview, matcher.clone());
        let response = app.clone().oneshot(task_match_request(br#"{"device_id":"device-01","model_ref":"qwen2.5:7b","requirements":{"required_capabilities":["chat"]}}"#)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(matcher.calls.load(Ordering::SeqCst), 0);
        let mut request = task_match_request(br#"{"device_id":"device-01","model_ref":"qwen2.5:7b","requirements":{"required_capabilities":["chat"]}}"#);
        request
            .headers_mut()
            .insert(COOKIE, HeaderValue::from_str(&valid_cookie()).unwrap());
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(matcher.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn task_match_route_rejects_cross_site_and_unknown_fields_before_dispatch() {
        let matcher = mock_task_match_service();
        let app = router_with_model_task_match(Arc::new(MockService::success()), matcher.clone());
        let mut cross_site = task_match_request(br#"{"device_id":"device-01","model_ref":"qwen2.5:7b","requirements":{"required_capabilities":["chat"]}}"#);
        cross_site
            .headers_mut()
            .insert(COOKIE, HeaderValue::from_str(&valid_cookie()).unwrap());
        cross_site
            .headers_mut()
            .insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        let response = app.clone().oneshot(cross_site).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let mut unknown = task_match_request(br#"{"device_id":"device-01","model_ref":"qwen2.5:7b","tenant_id":"attacker","requirements":{"required_capabilities":["chat"]}}"#);
        unknown
            .headers_mut()
            .insert(COOKIE, HeaderValue::from_str(&valid_cookie()).unwrap());
        let response = app.oneshot(unknown).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(matcher.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn task_match_route_rejects_oversized_body_before_service_dispatch() {
        let matcher = mock_task_match_service();
        let mut request = task_match_request(&vec![b'x'; MAX_MODEL_TASK_MATCH_BODY_BYTES + 1]);
        request
            .headers_mut()
            .insert(COOKIE, HeaderValue::from_str(&valid_cookie()).unwrap());
        request.headers_mut().insert(
            CONTENT_LENGTH,
            HeaderValue::from_str(&(MAX_MODEL_TASK_MATCH_BODY_BYTES + 1).to_string()).unwrap(),
        );
        let response =
            router_with_model_task_match(Arc::new(MockService::success()), matcher.clone())
                .oneshot(request)
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(matcher.calls.load(Ordering::SeqCst), 0);
    }
    #[tokio::test]
    async fn combined_router_exposes_both_ingest_and_read_only_model_match_ports() {
        let telemetry = Arc::new(MockTelemetryService::success());
        let matcher = mock_task_match_service();
        let app = router_with_device_telemetry_and_model_task_match(
            Arc::new(MockService::success()),
            telemetry.clone(),
            matcher.clone(),
        );
        let mut match_request = task_match_request(
            br#"{"device_id":"device-01","model_ref":"qwen2.5:7b","requirements":{"required_capabilities":["chat"]}}"#,
        );
        match_request
            .headers_mut()
            .insert(COOKIE, HeaderValue::from_str(&valid_cookie()).unwrap());
        let match_response = app.clone().oneshot(match_request).await.unwrap();
        assert_eq!(match_response.status(), StatusCode::OK);
        assert_eq!(matcher.calls.load(Ordering::SeqCst), 1);

        let telemetry_response = app
            .oneshot(telemetry_request(br#"{"schema_version":2}"#.to_vec()))
            .await
            .unwrap();
        assert_eq!(telemetry_response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            telemetry_response
                .headers()
                .get("cache-control")
                .and_then(|value| value.to_str().ok()),
            Some("no-store"),
            "the composed telemetry route must retain response cache protections"
        );
        assert_eq!(
            telemetry_response
                .headers()
                .get("x-content-type-options")
                .and_then(|value| value.to_str().ok()),
            Some("nosniff"),
            "the composed telemetry route must retain security headers"
        );
        assert_eq!(telemetry.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn overview_admission_holds_its_slot_until_blocking_service_work_finishes() {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let service = Arc::new(BlockingOverviewService {
            calls: AtomicUsize::new(0),
            entered: Mutex::new(Some(entered_tx)),
            release: Arc::clone(&release),
        });
        let state = AppState {
            service: Some(service.clone()),
            async_service: None,
            telemetry: None,
            model_task_match: None,
            telemetry_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_DEVICE_TELEMETRY_INGESTS)),
            overview_slots: Arc::new(Semaphore::new(1)),
            model_task_match_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MODEL_TASK_MATCH_CALLS)),
        };
        let app = build_router(state, false);

        let mut first_request = request(Method::GET, OPERATOR_OVERVIEW_PATH);
        let _ = first_request
            .headers_mut()
            .insert(COOKIE, HeaderValue::from_str(&valid_cookie()).unwrap());
        let first_app = app.clone();
        let first = tokio::spawn(async move { first_app.oneshot(first_request).await.unwrap() });

        tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(2)))
            .await
            .expect("entry wait task should complete")
            .expect("first overview call should enter the blocking service");

        let mut second_request = request(Method::GET, OPERATOR_OVERVIEW_PATH);
        let _ = second_request
            .headers_mut()
            .insert(COOKIE, HeaderValue::from_str(&valid_cookie()).unwrap());
        let second = app.oneshot(second_request).await.unwrap();
        assert_eq!(second.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            service.calls.load(Ordering::SeqCst),
            1,
            "the rejected request must not enter the blocking service"
        );

        let (released, condition) = &*release;
        *released.lock().expect("release mutex") = true;
        condition.notify_one();

        let first = tokio::time::timeout(Duration::from_secs(2), first)
            .await
            .expect("the admitted overview call should finish")
            .expect("overview task should not panic");
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(service.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn saturated_overview_admission_rejects_before_service_dispatch() {
        let service = Arc::new(MockService::success());
        let state = AppState {
            service: Some(service.clone()),
            async_service: None,
            telemetry: None,
            model_task_match: None,
            telemetry_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_DEVICE_TELEMETRY_INGESTS)),
            overview_slots: Arc::new(Semaphore::new(0)),
            model_task_match_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MODEL_TASK_MATCH_CALLS)),
        };
        let mut request = request(Method::GET, OPERATOR_OVERVIEW_PATH);
        let _ = request
            .headers_mut()
            .insert(COOKIE, HeaderValue::from_str(&valid_cookie()).unwrap());
        let _ = request.headers_mut().insert(
            HeaderName::from_static("sec-fetch-site"),
            HeaderValue::from_static("same-origin"),
        );

        let response = build_router(state, false).oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(service.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn oversized_overview_response_is_rejected_with_a_generic_error() {
        let state = AppState {
            service: Some(Arc::new(OversizedOverviewService)),
            async_service: None,
            telemetry: None,
            model_task_match: None,
            telemetry_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_DEVICE_TELEMETRY_INGESTS)),
            overview_slots: Arc::new(Semaphore::new(1)),
            model_task_match_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MODEL_TASK_MATCH_CALLS)),
        };
        let app = build_router(state, false);
        let mut request = request(Method::GET, OPERATOR_OVERVIEW_PATH);
        let _ = request
            .headers_mut()
            .insert(COOKIE, HeaderValue::from_str(&valid_cookie()).unwrap());

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let body = to_bytes(response.into_body(), 128).await.unwrap();
        assert_eq!(body.as_ref(), br#"{"error":"invalid_response"}"#);
    }

    #[tokio::test]
    async fn overview_admission_releases_its_slot_when_blocking_service_panics() {
        let service = Arc::new(PanicOnceOverviewService {
            should_panic: AtomicBool::new(true),
            calls: AtomicUsize::new(0),
        });
        let state = AppState {
            service: Some(service.clone()),
            async_service: None,
            telemetry: None,
            model_task_match: None,
            telemetry_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_DEVICE_TELEMETRY_INGESTS)),
            overview_slots: Arc::new(Semaphore::new(1)),
            model_task_match_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MODEL_TASK_MATCH_CALLS)),
        };
        let app = build_router(state, false);

        let mut first_request = request(Method::GET, OPERATOR_OVERVIEW_PATH);
        let _ = first_request
            .headers_mut()
            .insert(COOKIE, HeaderValue::from_str(&valid_cookie()).unwrap());
        let first = app
            .clone()
            .oneshot(first_request)
            .await
            .expect("the handler should convert a blocking-task panic to a response");
        assert_eq!(first.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(service.calls.load(Ordering::SeqCst), 1);

        let mut second_request = request(Method::GET, OPERATOR_OVERVIEW_PATH);
        let _ = second_request
            .headers_mut()
            .insert(COOKIE, HeaderValue::from_str(&valid_cookie()).unwrap());
        let second = app
            .oneshot(second_request)
            .await
            .expect("the second overview request should complete");
        assert_eq!(
            second.status(),
            StatusCode::OK,
            "the semaphore permit must be released while unwinding the panicked blocking task"
        );
        assert_eq!(service.calls.load(Ordering::SeqCst), 2);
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
        let _ = request
            .headers_mut()
            .append(fetch_site.clone(), HeaderValue::from_static("same-origin"));
        let _ = request
            .headers_mut()
            .append(fetch_site, HeaderValue::from_static("same-origin"));

        let response = router(service.clone()).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(service.calls.load(Ordering::SeqCst), 0);
    }

    struct AsyncPendingDropGuard(std::sync::Arc<std::sync::atomic::AtomicBool>);
    impl Drop for AsyncPendingDropGuard {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    struct PendingAsyncOverviewService(std::sync::Arc<std::sync::atomic::AtomicBool>);
    impl AsyncOperatorOverviewService for PendingAsyncOverviewService {
        fn get_overview_json<'a>(
            &'a self,
            _session_token: &'a str,
            _now_unix_ms: u64,
        ) -> Pin<Box<dyn Future<Output = Result<String, OperatorServiceError>> + Send + 'a>>
        {
            let guard = AsyncPendingDropGuard(self.0.clone());
            Box::pin(async move {
                let _guard = guard;
                std::future::pending::<Result<String, OperatorServiceError>>().await
            })
        }
    }

    struct StaticAsyncOverviewService;
    impl AsyncOperatorOverviewService for StaticAsyncOverviewService {
        fn get_overview_json<'a>(
            &'a self,
            _session_token: &'a str,
            _now_unix_ms: u64,
        ) -> Pin<Box<dyn Future<Output = Result<String, OperatorServiceError>> + Send + 'a>>
        {
            Box::pin(async { Ok(r#"{"ok":true}"#.to_owned()) })
        }
    }

    #[tokio::test]
    async fn async_overview_router_dispatches_to_the_injected_service() {
        let mut request = request(Method::GET, OPERATOR_OVERVIEW_PATH);
        let _ = request
            .headers_mut()
            .insert(COOKIE, HeaderValue::from_str(&valid_cookie()).unwrap());
        let response =
            router_with_async_overview_service(std::sync::Arc::new(StaticAsyncOverviewService))
                .oneshot(request)
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), MAX_OPERATOR_OVERVIEW_RESPONSE_BYTES)
            .await
            .unwrap();
        assert_eq!(std::str::from_utf8(&body).unwrap(), r#"{"ok":true}"#);
    }

    #[tokio::test]
    async fn async_overview_and_device_telemetry_share_one_composed_router() {
        let overview_request = {
            let mut req = request(Method::GET, OPERATOR_OVERVIEW_PATH);
            req.headers_mut()
                .insert(COOKIE, HeaderValue::from_str(&valid_cookie()).unwrap());
            req
        };
        let telemetry = Arc::new(MockTelemetryService::success());
        let app = router_with_async_overview_and_device_telemetry(
            Arc::new(StaticAsyncOverviewService),
            telemetry.clone(),
        );

        let overview_response = app.clone().oneshot(overview_request).await.unwrap();
        assert_eq!(overview_response.status(), StatusCode::OK);
        assert_eq!(
            overview_response
                .headers()
                .get("cache-control")
                .and_then(|value| value.to_str().ok()),
            Some("no-store"),
            "the composed async overview route must retain response cache protections"
        );
        assert_eq!(
            overview_response
                .headers()
                .get("x-content-type-options")
                .and_then(|value| value.to_str().ok()),
            Some("nosniff"),
            "the composed async overview route must retain security headers"
        );
        let overview_body = to_bytes(
            overview_response.into_body(),
            MAX_OPERATOR_OVERVIEW_RESPONSE_BYTES,
        )
        .await
        .unwrap();
        assert_eq!(
            std::str::from_utf8(&overview_body).unwrap(),
            r#"{"ok":true}"#
        );

        let raw_body = br#"{"schema_version":2,"device_id":"device-01"}"#.to_vec();
        let telemetry_response = app
            .oneshot(telemetry_request(raw_body.clone()))
            .await
            .unwrap();
        assert_eq!(telemetry_response.status(), StatusCode::NO_CONTENT);
        assert_eq!(telemetry.calls.load(Ordering::SeqCst), 1);
        let captured = telemetry.captured.lock().unwrap();
        assert_eq!(captured.as_ref().unwrap().body, raw_body);
    }

    #[tokio::test]
    async fn async_overview_timeout_drops_the_service_future() {
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let service = PendingAsyncOverviewService(dropped.clone());
        let result = call_async_operator_overview(
            &service,
            "valid-session-token",
            1_000,
            Duration::from_millis(1),
        )
        .await;
        assert!(result.is_err(), "a stalled async overview must time out");
        assert!(
            dropped.load(std::sync::atomic::Ordering::SeqCst),
            "timeout must drop the service future so its transaction can roll back"
        );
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
    #[tokio::test]
    async fn security_headers_cover_success_and_error_responses() {
        let mut success_request = request(Method::GET, OPERATOR_OVERVIEW_PATH);
        success_request
            .headers_mut()
            .insert(COOKIE, HeaderValue::from_str(&valid_cookie()).unwrap());
        let success = router(Arc::new(MockService::success()))
            .oneshot(success_request)
            .await
            .unwrap();
        assert_eq!(success.status(), StatusCode::OK);

        // Authentication rejection must receive the same response protections;
        // middleware ordering must not leave 401 responses outside the policy.
        let unauthorized = router(Arc::new(MockService::success()))
            .oneshot(request(Method::GET, OPERATOR_OVERVIEW_PATH))
            .await
            .unwrap();
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

        let not_found = router(Arc::new(MockService::success()))
            .oneshot(request(Method::GET, "/not-a-route"))
            .await
            .unwrap();
        assert_eq!(not_found.status(), StatusCode::NOT_FOUND);

        let mut service_error_request = request(Method::GET, OPERATOR_OVERVIEW_PATH);
        service_error_request
            .headers_mut()
            .insert(COOKIE, HeaderValue::from_str(&valid_cookie()).unwrap());
        let service_error = router(Arc::new(MockService::failing(
            OperatorServiceError::AuditUnavailable,
        )))
        .oneshot(service_error_request)
        .await
        .unwrap();
        assert_eq!(service_error.status(), StatusCode::SERVICE_UNAVAILABLE);

        for response in [&success, &unauthorized, &not_found, &service_error] {
            let headers = response.headers();
            assert_eq!(headers.get(CACHE_CONTROL).unwrap(), "no-store");
            assert_eq!(headers.get(PRAGMA).unwrap(), "no-cache");
            assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
            assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");
            assert_eq!(
                headers.get("content-security-policy").unwrap(),
                "default-src 'none'; base-uri 'none'; object-src 'none'; form-action 'none'; frame-ancestors 'none'"
            );
            assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
            assert_eq!(headers.get(VARY).unwrap(), "Cookie");
        }
    }
}
