//! Bounded HTTP ingress for consented Enterprise model/runtime inventory v2.
//!
//! Mount this router only in a customer-hosted service after injecting a trusted
//! inventory transaction adapter. The adapter receives the exact body and the
//! two allowlisted device-authentication headers. It MUST verify the enrolled
//! device signature over those exact bytes, resolve device/tenant/key generation
//! from trusted state, enforce owner consent and administrator authorisation,
//! validate the complete shared JSON Schema, claim replay state, and commit the
//! inventory plus its minimal audit receipt in one tenant-scoped transaction.
//! Return success only after commit. Cancellation must roll back before a
//! database connection is reused. This transport router does not authenticate,
//! persist, grant execution rights, or dispatch workloads.
#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::{to_bytes, Body};
use axum::extract::{OriginalUri, Request, State};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE, TRANSFER_ENCODING};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use tokio::sync::Semaphore;
use ujani_enterprise_policy::operator_http_contract::{
    resolve_route, HttpMethod, OperatorHttpRoute, MAX_MODEL_INVENTORY_BODY_BYTES,
};

pub const DEVICE_MODEL_INVENTORY_ROUTE_PATTERN: &str =
    "/api/v1/devices/{device_id}/model-inventory";
pub const DEVICE_MODEL_INVENTORY_BODY_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEVICE_MODEL_INVENTORY_SERVICE_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_CONCURRENT_DEVICE_MODEL_INVENTORY_INGESTS: usize = 8;
pub const MAX_DEVICE_AUTH_HEADER_FIELDS: usize = 2;
pub const MAX_DEVICE_AUTH_HEADER_BYTES: usize = 4 * 1024;

const DEVICE_KEY_ID_HEADER: &str = "x-ujani-device-key-id";
const DEVICE_SIGNATURE_HEADER: &str = "x-ujani-device-signature";

/// Exact untrusted transport envelope. The body is unchanged from the bytes
/// received by Axum; the two authentication headers are allowlisted, not trusted.
#[derive(Debug, Clone)]
pub struct DeviceModelInventoryHttpRequest {
    pub device_id: String,
    pub path: String,
    pub device_headers: HeaderMap,
    pub raw_body: Vec<u8>,
    pub received_at_unix_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceModelInventoryServiceError {
    Unauthorized,
    Forbidden,
    InvalidRequest,
    Conflict,
    Unavailable,
}

/// Trusted host port for authenticated inventory admission and persistence.
/// Implementations own signature verification, current trust, dual consent,
/// full schema validation, replay/idempotency and the atomic tenant transaction.
pub trait DeviceModelInventoryIngestService: Send + Sync + 'static {
    fn ingest<'a>(
        &'a self,
        request: DeviceModelInventoryHttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<(), DeviceModelInventoryServiceError>> + Send + 'a>>;
}

#[derive(Clone)]
struct AppState {
    service: Arc<dyn DeviceModelInventoryIngestService>,
    slots: Arc<Semaphore>,
}

/// Construct an inventory-ingress router only when the host has a trusted
/// transaction service to inject. Merge it into the customer-hosted router;
/// the ordinary overview-only router does not expose this route by default.
pub fn router(service: Arc<dyn DeviceModelInventoryIngestService>) -> Router {
    let state = AppState {
        service,
        slots: Arc::new(Semaphore::new(
            MAX_CONCURRENT_DEVICE_MODEL_INVENTORY_INGESTS,
        )),
    };
    Router::new()
        .route(DEVICE_MODEL_INVENTORY_ROUTE_PATTERN, post(ingest_inventory))
        .fallback(not_found)
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

async fn ingest_inventory(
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
    if contract.route != OperatorHttpRoute::DeviceModelInventory
        || contract.max_body_bytes != MAX_MODEL_INVENTORY_BODY_BYTES
    {
        return json_response(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#);
    }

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
        Ok(value) => value,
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

    // Reject malformed authentication envelopes and reserve capacity before
    // buffering an untrusted body or entering the injected transaction service.
    let Some(device_headers) = extract_device_auth_headers(&parts.headers) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            r#"{"error":"invalid_device_auth_headers"}"#,
        );
    };
    let device_id = uri.path().split('/').nth(4).unwrap_or_default().to_owned();
    let _permit = match state.slots.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"service_unavailable"}"#,
            );
        }
    };

    let raw_body = match tokio::time::timeout(
        DEVICE_MODEL_INVENTORY_BODY_TIMEOUT,
        to_bytes(body, contract.max_body_bytes),
    )
    .await
    {
        Ok(Ok(bytes)) if !bytes.is_empty() => {
            if declared_length.is_some_and(|length| length != bytes.len()) {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    r#"{"error":"content_length_mismatch"}"#,
                );
            }
            bytes.to_vec()
        }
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
    let service_request = DeviceModelInventoryHttpRequest {
        device_id,
        path: uri.path().to_owned(),
        device_headers,
        raw_body,
        received_at_unix_ms,
    };
    match tokio::time::timeout(
        DEVICE_MODEL_INVENTORY_SERVICE_TIMEOUT,
        state.service.ingest(service_request),
    )
    .await
    {
        Ok(Ok(())) => empty_response(StatusCode::NO_CONTENT),
        Ok(Err(error)) => service_error_response(error),
        Err(_) => json_response(
            StatusCode::GATEWAY_TIMEOUT,
            r#"{"error":"service_timeout"}"#,
        ),
    }
}

fn extract_device_auth_headers(headers: &HeaderMap) -> Option<HeaderMap> {
    let mut selected = HeaderMap::new();
    let mut field_count = 0usize;
    let mut byte_count = 0usize;
    for name in headers.keys() {
        if !name.as_str().starts_with("x-ujani-device-") {
            continue;
        }
        if name.as_str() != DEVICE_KEY_ID_HEADER && name.as_str() != DEVICE_SIGNATURE_HEADER {
            return None;
        }
        let mut values = headers.get_all(name).iter();
        let value = values.next()?;
        if values.next().is_some() {
            return None;
        }
        // Match the telemetry ingress envelope: only visible ASCII is allowed.
        // The trusted service still owns key-id syntax, signature decoding and
        // cryptographic verification; transport must not pass ambiguous bytes.
        let text = value.to_str().ok()?;
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_graphic()) {
            return None;
        }
        field_count = field_count.checked_add(1)?;
        byte_count = byte_count
            .checked_add(name.as_str().len())?
            .checked_add(value.as_bytes().len())?;
        if field_count > MAX_DEVICE_AUTH_HEADER_FIELDS || byte_count > MAX_DEVICE_AUTH_HEADER_BYTES
        {
            return None;
        }
        let _ = selected.append(name.clone(), value.clone());
    }
    if field_count != MAX_DEVICE_AUTH_HEADER_FIELDS
        || selected.get(DEVICE_KEY_ID_HEADER).is_none()
        || selected.get(DEVICE_SIGNATURE_HEADER).is_none()
    {
        return None;
    }
    Some(selected)
}

fn is_cross_site_browser_request(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all("sec-fetch-site").iter();
    match values.next() {
        Some(value) => values.next().is_some() || value.as_bytes() != b"same-origin",
        None => false,
    }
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
    match parameters.next() {
        None => true,
        Some(parameter) => {
            parameter.trim().eq_ignore_ascii_case("charset=utf-8") && parameters.next().is_none()
        }
    }
}

fn declared_content_length(headers: &HeaderMap) -> Result<Option<usize>, ()> {
    let mut values = headers.get_all(CONTENT_LENGTH).iter();
    let Some(value) = values.next() else {
        return if headers.contains_key(TRANSFER_ENCODING) {
            Err(())
        } else {
            Ok(None)
        };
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

fn current_unix_time_ms() -> Option<u64> {
    let duration = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    u64::try_from(duration.as_millis()).ok()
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

fn empty_response(status: StatusCode) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

fn service_error_response(error: DeviceModelInventoryServiceError) -> Response {
    match error {
        DeviceModelInventoryServiceError::Unauthorized => {
            json_response(StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#)
        }
        DeviceModelInventoryServiceError::Forbidden => {
            json_response(StatusCode::FORBIDDEN, r#"{"error":"forbidden"}"#)
        }
        DeviceModelInventoryServiceError::InvalidRequest => {
            json_response(StatusCode::BAD_REQUEST, r#"{"error":"invalid_request"}"#)
        }
        DeviceModelInventoryServiceError::Conflict => {
            json_response(StatusCode::CONFLICT, r#"{"error":"conflict"}"#)
        }
        DeviceModelInventoryServiceError::Unavailable => json_response(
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
    let _ = headers.insert(
        HeaderName::from_static("cache-control"),
        HeaderValue::from_static("no-store"),
    );
    let _ = headers.insert(
        HeaderName::from_static("pragma"),
        HeaderValue::from_static("no-cache"),
    );
    let _ = headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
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
        HeaderValue::from_static(
            "default-src 'none'; base-uri 'none'; object-src 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{Method, Request as HttpRequest};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;
    use tower::ServiceExt;

    struct CapturedRequest {
        device_id: String,
        path: String,
        body: Vec<u8>,
        headers: HeaderMap,
    }

    struct MockService {
        calls: AtomicUsize,
        error: Option<DeviceModelInventoryServiceError>,
        captured: Mutex<Option<CapturedRequest>>,
    }

    impl MockService {
        fn success() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                error: None,
                captured: Mutex::new(None),
            }
        }

        fn failing(error: DeviceModelInventoryServiceError) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                error: Some(error),
                captured: Mutex::new(None),
            }
        }
    }

    impl DeviceModelInventoryIngestService for MockService {
        fn ingest<'a>(
            &'a self,
            request: DeviceModelInventoryHttpRequest,
        ) -> Pin<Box<dyn Future<Output = Result<(), DeviceModelInventoryServiceError>> + Send + 'a>>
        {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                *self.captured.lock().unwrap() = Some(CapturedRequest {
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

    struct PendingService {
        dropped: Arc<AtomicBool>,
        calls: Arc<AtomicUsize>,
    }

    struct DropSignal(Arc<AtomicBool>);

    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    impl DeviceModelInventoryIngestService for PendingService {
        fn ingest<'a>(
            &'a self,
            _request: DeviceModelInventoryHttpRequest,
        ) -> Pin<Box<dyn Future<Output = Result<(), DeviceModelInventoryServiceError>> + Send + 'a>>
        {
            let dropped = self.dropped.clone();
            let calls = self.calls.clone();
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                let _signal = DropSignal(dropped);
                std::future::pending::<Result<(), DeviceModelInventoryServiceError>>().await
            })
        }
    }

    fn request(body: Vec<u8>) -> HttpRequest<Body> {
        let mut request = HttpRequest::builder()
            .method(Method::POST)
            .uri("/api/v1/devices/device-01/model-inventory")
            .header(CONTENT_TYPE, "application/json")
            .header(DEVICE_KEY_ID_HEADER, "key-01")
            .header(DEVICE_SIGNATURE_HEADER, "opaque-test-signature")
            .body(Body::from(body))
            .unwrap();
        request
            .headers_mut()
            .insert("cookie", HeaderValue::from_static("must-not-be-forwarded"));
        request
    }

    #[test]
    fn json_content_type_rejects_duplicate_or_unknown_parameters() {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        assert!(is_json_content_type(&headers));

        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        assert!(is_json_content_type(&headers));

        for invalid in [
            "application/json; charset=utf-8; charset=utf-8",
            "application/json; charset=utf-8; charset=iso-8859-1",
            "application/json; boundary=anything",
            "application/json;",
        ] {
            headers.insert(CONTENT_TYPE, HeaderValue::from_str(invalid).unwrap());
            assert!(
                !is_json_content_type(&headers),
                "ambiguous or unsupported content type must fail closed: {invalid:?}"
            );
        }

        headers.append(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        assert!(!is_json_content_type(&headers));
    }

    #[test]
    fn declared_content_length_rejects_ambiguous_or_malformed_request_framing() {
        let headers = HeaderMap::new();
        assert_eq!(declared_content_length(&headers), Ok(None));

        let mut valid = HeaderMap::new();
        valid.insert(CONTENT_LENGTH, HeaderValue::from_static("123"));
        assert_eq!(declared_content_length(&valid), Ok(Some(123)));

        let mut duplicate = HeaderMap::new();
        duplicate.append(CONTENT_LENGTH, HeaderValue::from_static("12"));
        duplicate.append(CONTENT_LENGTH, HeaderValue::from_static("12"));
        assert_eq!(declared_content_length(&duplicate), Err(()));

        for malformed in ["", "+12", "-1", "12x", " 12", "184467440737095516160"] {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_LENGTH, HeaderValue::from_str(malformed).unwrap());
            assert_eq!(
                declared_content_length(&headers),
                Err(()),
                "malformed Content-Length must fail closed: {malformed:?}"
            );
        }

        let mut transfer_encoding_only = HeaderMap::new();
        transfer_encoding_only.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        assert_eq!(declared_content_length(&transfer_encoding_only), Err(()));

        let mut conflicting = HeaderMap::new();
        conflicting.insert(CONTENT_LENGTH, HeaderValue::from_static("12"));
        conflicting.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        assert_eq!(declared_content_length(&conflicting), Err(()));
    }

    #[tokio::test]
    async fn ingress_preserves_exact_body_and_only_allowlisted_device_headers() {
        let service = Arc::new(MockService::success());
        let raw_body = br#"{"schema_version":2,"models":[]}"#.to_vec();
        let response = router(service.clone())
            .oneshot(request(raw_body.clone()))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(service.calls.load(Ordering::SeqCst), 1);
        let captured = service.captured.lock().unwrap();
        let captured = captured.as_ref().unwrap();
        assert_eq!(captured.device_id, "device-01");
        assert_eq!(captured.path, "/api/v1/devices/device-01/model-inventory");
        assert_eq!(captured.body, raw_body);
        assert_eq!(captured.headers.len(), 2);
        assert_eq!(captured.headers[DEVICE_KEY_ID_HEADER], "key-01");
        assert_eq!(
            captured.headers[DEVICE_SIGNATURE_HEADER],
            "opaque-test-signature"
        );
        assert!(captured.headers.get("cookie").is_none());
    }

    #[tokio::test]
    async fn rejects_missing_unknown_and_duplicate_authentication_headers_before_dispatch() {
        let service = Arc::new(MockService::success());
        let mut missing = request(br#"{"schema_version":2}"#.to_vec());
        missing.headers_mut().remove(DEVICE_KEY_ID_HEADER);
        let response = router(service.clone()).oneshot(missing).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let mut unknown = request(br#"{"schema_version":2}"#.to_vec());
        unknown.headers_mut().insert(
            "x-ujani-device-tenant",
            HeaderValue::from_static("tenant-a"),
        );
        let response = router(service.clone()).oneshot(unknown).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let mut duplicate = request(br#"{"schema_version":2}"#.to_vec());
        duplicate.headers_mut().append(
            HeaderName::from_static(DEVICE_SIGNATURE_HEADER),
            HeaderValue::from_static("second-signature"),
        );
        let response = router(service.clone()).oneshot(duplicate).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        for (header, value) in [
            (DEVICE_KEY_ID_HEADER, ""),
            (DEVICE_KEY_ID_HEADER, " "),
            (DEVICE_SIGNATURE_HEADER, ""),
            (DEVICE_SIGNATURE_HEADER, "  "),
        ] {
            let mut invalid = request(br#"{"schema_version":2}"#.to_vec());
            invalid
                .headers_mut()
                .insert(header, HeaderValue::from_static(value));
            let response = router(service.clone()).oneshot(invalid).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }

        let mut non_ascii = request(br#"{"schema_version":2}"#.to_vec());
        non_ascii.headers_mut().insert(
            DEVICE_SIGNATURE_HEADER,
            HeaderValue::from_bytes(&[0xff]).unwrap(),
        );
        let response = router(service.clone()).oneshot(non_ascii).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let mut oversized_auth = request(br#"{"schema_version":2}"#.to_vec());
        oversized_auth.headers_mut().insert(
            DEVICE_KEY_ID_HEADER,
            HeaderValue::from_str(&"k".repeat(MAX_DEVICE_AUTH_HEADER_BYTES)).unwrap(),
        );
        let response = router(service.clone())
            .oneshot(oversized_auth)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        for (header, value) in [
            (DEVICE_KEY_ID_HEADER, b"device\tkey".as_slice()),
            (DEVICE_SIGNATURE_HEADER, b"signature\tvalue".as_slice()),
        ] {
            let mut control_bearing = request(br#"{"schema_version":2}"#.to_vec());
            control_bearing
                .headers_mut()
                .insert(header, HeaderValue::from_bytes(value).unwrap());
            let response = router(service.clone())
                .oneshot(control_bearing)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
        assert_eq!(service.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn rejects_query_cross_site_wrong_media_and_oversized_body_before_dispatch() {
        let service = Arc::new(MockService::success());
        let query = router(service.clone())
            .oneshot(
                HttpRequest::builder()
                    .method(Method::POST)
                    .uri("/api/v1/devices/device-01/model-inventory?tenant=tenant-b")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(query.status(), StatusCode::NOT_FOUND);

        let mut cross_site = request(br#"{"schema_version":2}"#.to_vec());
        cross_site
            .headers_mut()
            .insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        let response = router(service.clone()).oneshot(cross_site).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let mut wrong_type = request(br#"{"schema_version":2}"#.to_vec());
        wrong_type
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        let response = router(service.clone()).oneshot(wrong_type).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        let mut oversized = request(vec![b'x'; MAX_MODEL_INVENTORY_BODY_BYTES + 1]);
        oversized.headers_mut().insert(
            CONTENT_LENGTH,
            HeaderValue::from_str(&(MAX_MODEL_INVENTORY_BODY_BYTES + 1).to_string()).unwrap(),
        );
        let response = router(service.clone()).oneshot(oversized).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(service.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn maps_trusted_service_errors_without_disclosing_internal_details() {
        let service = Arc::new(MockService::failing(
            DeviceModelInventoryServiceError::Conflict,
        ));
        let response = router(service)
            .oneshot(request(br#"{"schema_version":2}"#.to_vec()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(body.as_ref(), br#"{"error":"conflict"}"#);
    }

    #[tokio::test]
    async fn service_timeout_drops_the_pending_ingest_future() {
        let dropped = Arc::new(AtomicBool::new(false));
        let service = Arc::new(PendingService {
            dropped: dropped.clone(),
            calls: Arc::new(AtomicUsize::new(0)),
        });
        let response = router(service)
            .oneshot(request(br#"{"schema_version":2}"#.to_vec()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn successful_responses_are_no_store_and_have_security_headers() {
        let response = router(Arc::new(MockService::success()))
            .oneshot(request(br#"{"schema_version":2}"#.to_vec()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert_eq!(response.headers()["x-content-type-options"], "nosniff");
        assert_eq!(response.headers()["referrer-policy"], "no-referrer");
    }

    #[tokio::test]
    async fn rejects_ambiguous_request_framing_before_ingest_dispatch() {
        let service = Arc::new(MockService::success());

        let mut duplicate = request(br#"{"schema_version":2}"#.to_vec());
        duplicate
            .headers_mut()
            .append(CONTENT_LENGTH, HeaderValue::from_static("12"));
        duplicate
            .headers_mut()
            .append(CONTENT_LENGTH, HeaderValue::from_static("12"));
        let response = router(service.clone()).oneshot(duplicate).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let mut malformed = request(br#"{"schema_version":2}"#.to_vec());
        malformed
            .headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from_static("12x"));
        let response = router(service.clone()).oneshot(malformed).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let mut mismatched = request(br#"{"schema_version":2}"#.to_vec());
        mismatched
            .headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from_static("999"));
        let response = router(service.clone()).oneshot(mismatched).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let mut transfer_encoding_only = request(br#"{"schema_version":2}"#.to_vec());
        transfer_encoding_only
            .headers_mut()
            .insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        let response = router(service.clone())
            .oneshot(transfer_encoding_only)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let mut conflicting = request(br#"{"schema_version":2}"#.to_vec());
        conflicting
            .headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from_static("12"));
        conflicting
            .headers_mut()
            .insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        let response = router(service.clone()).oneshot(conflicting).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        assert_eq!(
            service.calls.load(Ordering::SeqCst),
            0,
            "ambiguous framing must be rejected before ingest is invoked"
        );
    }
}
