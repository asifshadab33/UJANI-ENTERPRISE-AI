//! Async transaction boundary for customer-hosted tenant-scoped operator reads.
//!
//! This is a provider-neutral contract and policy flow, not a PostgreSQL driver,
//! pool, listener or production composition root. Implementations must derive
//! transaction-local tenant context only from a VerifiedPrincipal, keep the
//! overview read and audit append in the same transaction, and commit before
//! returning a successful response. Dropping an uncommitted transaction (also
//! when a future is cancelled) MUST roll it back before its connection is reused.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use ujani_enterprise_policy::operator_control_plane::{
    validate_operator_overview, OperatorAuditEvent, OperatorAuditOutcome, OperatorOverview,
    OperatorRole as PolicyRole,
};

use crate::authenticated_principal::{OperatorRole as IdentityRole, VerifiedPrincipal};
use crate::{AsyncOperatorOverviewService, OperatorServiceError};

pub type TransactionFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Bound each customer-hosted database phase; a timed-out in-flight transaction
/// is dropped so the adapter must roll it back before returning its connection.
#[cfg(not(test))]
const TRANSACTION_STEP_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(test)]
const TRANSACTION_STEP_TIMEOUT: Duration = Duration::from_millis(25);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TenantTransactionError {
    Unavailable,
    IntegrityFailure,
    CommitOutcomeUnknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TenantTransactionBoundaryError {
    PrincipalExpired,
    TenantContextMismatch,
    RepositoryUnavailable,
    InvalidOverview,
    AuditUnavailable,
    CommitFailed,
    OperationTimedOut,
    CommitOutcomeUnknown,
}

/// A single database transaction already bound to the verified principal's tenant.
/// Every method, including audit append, must use this same underlying transaction.
pub trait TenantOverviewTransaction: Send {
    /// Return the tenant actually bound to the transaction-local database context.
    fn tenant_id(&self) -> &str;

    fn load_tenant_overview<'a>(
        &'a mut self,
        now_unix_ms: u64,
    ) -> TransactionFuture<'a, Result<OperatorOverview, TenantTransactionError>>;

    fn append_audit<'a>(
        &'a mut self,
        event: OperatorAuditEvent,
    ) -> TransactionFuture<'a, Result<(), TenantTransactionError>>;

    /// Consume and commit the transaction. A successful return means the commit
    /// is durable. Ambiguous commit outcomes must return CommitOutcomeUnknown;
    /// callers must not report success or create authority from that outcome.
    fn commit(self: Box<Self>) -> TransactionFuture<'static, Result<(), TenantTransactionError>>;
}

/// Begins a transaction using only server-verified identity. Implementations must
/// set tenant context transaction-locally (never session-wide) and must not accept
/// a tenant identifier from HTTP headers, query parameters or request JSON.
///
/// Cancellation-safety is part of this contract: if `begin` has acquired a pool
/// connection or started a database transaction before its future is dropped, the
/// adapter must finish rollback/reset before that connection can be checked out by
/// another request. A timed-out begin is not permission to return a dirty session.
pub trait TenantOverviewTransactionFactory: Send + Sync {
    fn begin<'a>(
        &'a self,
        principal: &'a VerifiedPrincipal,
    ) -> TransactionFuture<
        'a,
        Result<Box<dyn TenantOverviewTransaction + 'a>, TenantTransactionError>,
    >;
}

/// Async authentication port for the HTTP overview composition. A customer host
/// must validate the signed session and durable revocation state here; request
/// headers, query parameters and JSON must never supply tenant or role authority.
pub trait AsyncOperatorPrincipalVerifier: Send + Sync {
    fn verify_current_principal<'a>(
        &'a self,
        session_token: &'a str,
        now_unix_ms: u64,
    ) -> TransactionFuture<'a, Result<VerifiedPrincipal, OperatorServiceError>>;
}

/// Composes verified session identity with the same-transaction overview/audit
/// boundary and exposes it through the async HTTP service port. The principal
/// verifier and transaction factory remain customer-hosted dependencies.
pub struct TenantOverviewHttpService<P, F> {
    principal_verifier: P,
    transaction_factory: F,
}

impl<P, F> TenantOverviewHttpService<P, F> {
    pub fn new(principal_verifier: P, transaction_factory: F) -> Self {
        Self {
            principal_verifier,
            transaction_factory,
        }
    }
}

impl<P, F> AsyncOperatorOverviewService for TenantOverviewHttpService<P, F>
where
    P: AsyncOperatorPrincipalVerifier + 'static,
    F: TenantOverviewTransactionFactory + Send + Sync + 'static,
{
    fn get_overview_json<'a>(
        &'a self,
        session_token: &'a str,
        now_unix_ms: u64,
    ) -> TransactionFuture<'a, Result<String, OperatorServiceError>> {
        Box::pin(async move {
            let principal = self
                .principal_verifier
                .verify_current_principal(session_token, now_unix_ms)
                .await?;
            let response_json =
                read_audited_tenant_overview(&self.transaction_factory, &principal, now_unix_ms)
                    .await
                    .map_err(map_transaction_boundary_error)?;
            Ok(response_json)
        })
    }
}

/// Compose the verified-principal tenant transaction with the bounded telemetry route.
/// The telemetry adapter remains a separate customer-owned trust boundary; it must
/// authenticate device signatures, current consent and replay state transactionally.
pub fn router_with_tenant_overview_and_device_telemetry<P, F>(
    principal_verifier: P,
    transaction_factory: F,
    telemetry: std::sync::Arc<dyn crate::DeviceTelemetryIngestService>,
) -> axum::Router
where
    P: AsyncOperatorPrincipalVerifier + 'static,
    F: TenantOverviewTransactionFactory + Send + Sync + 'static,
{
    let overview = TenantOverviewHttpService::new(principal_verifier, transaction_factory);
    crate::router_with_async_overview_and_device_telemetry(std::sync::Arc::new(overview), telemetry)
}

fn map_transaction_boundary_error(error: TenantTransactionBoundaryError) -> OperatorServiceError {
    match error {
        TenantTransactionBoundaryError::PrincipalExpired => OperatorServiceError::Unauthorized,
        TenantTransactionBoundaryError::TenantContextMismatch => {
            OperatorServiceError::InvalidTenantBoundary
        }
        TenantTransactionBoundaryError::InvalidOverview => OperatorServiceError::InvalidOverview,
        TenantTransactionBoundaryError::AuditUnavailable => OperatorServiceError::AuditUnavailable,
        TenantTransactionBoundaryError::RepositoryUnavailable
        | TenantTransactionBoundaryError::CommitFailed
        | TenantTransactionBoundaryError::OperationTimedOut
        | TenantTransactionBoundaryError::CommitOutcomeUnknown => {
            OperatorServiceError::RepositoryUnavailable
        }
    }
}

/// Read, validate and audit an operator overview in one transaction.
///
/// The caller must pass a principal minted by the authenticated identity flow and
/// a trusted server clock. Repository errors are themselves audited and committed
/// before the error is returned. Audit failure, invalid transaction tenant or
/// commit ambiguity fails closed. No overview is returned before commit succeeds.
pub async fn read_audited_tenant_overview<F>(
    factory: &F,
    principal: &VerifiedPrincipal,
    now_unix_ms: u64,
) -> Result<String, TenantTransactionBoundaryError>
where
    F: TenantOverviewTransactionFactory,
{
    read_audited_tenant_overview_with_timeout(
        factory,
        principal,
        now_unix_ms,
        TRANSACTION_STEP_TIMEOUT,
    )
    .await
}

async fn read_audited_tenant_overview_with_timeout<F>(
    factory: &F,
    principal: &VerifiedPrincipal,
    now_unix_ms: u64,
    step_timeout: Duration,
) -> Result<String, TenantTransactionBoundaryError>
where
    F: TenantOverviewTransactionFactory,
{
    if principal.expires_at_unix_ms() <= now_unix_ms {
        return Err(TenantTransactionBoundaryError::PrincipalExpired);
    }

    let begin_result = tokio::time::timeout(step_timeout, factory.begin(principal))
        .await
        .map_err(|_| TenantTransactionBoundaryError::OperationTimedOut)?;
    let mut transaction =
        begin_result.map_err(|_| TenantTransactionBoundaryError::RepositoryUnavailable)?;

    if transaction.tenant_id() != principal.tenant_id() {
        return Err(TenantTransactionBoundaryError::TenantContextMismatch);
    }

    let load_result =
        tokio::time::timeout(step_timeout, transaction.load_tenant_overview(now_unix_ms))
            .await
            .map_err(|_| TenantTransactionBoundaryError::OperationTimedOut)?;
    let overview = match load_result {
        Ok(overview) => overview,
        Err(_) => {
            append_audit(
                transaction.as_mut(),
                principal,
                now_unix_ms,
                OperatorAuditOutcome::RepositoryDenied,
                step_timeout,
            )
            .await?;
            commit_transaction(transaction, step_timeout).await?;
            return Err(TenantTransactionBoundaryError::RepositoryUnavailable);
        }
    };

    // Validate tenant identity and all collection/field bounds before building JSON.
    // OperatorOverview::to_json is intentionally a serializer for validated data;
    // calling it first would let a faulty repository force large allocations.
    let structurally_valid = overview.tenant_id == principal.tenant_id()
        && validate_operator_overview(&overview, now_unix_ms);
    let response_json = structurally_valid.then(|| overview.to_json());
    let valid = response_json
        .as_ref()
        .is_some_and(|json| !json.contains("overview_exceeds_response_budget"));
    let outcome = if valid {
        OperatorAuditOutcome::ReadSucceeded
    } else {
        OperatorAuditOutcome::InvalidOverview
    };

    append_audit(
        transaction.as_mut(),
        principal,
        now_unix_ms,
        outcome,
        step_timeout,
    )
    .await?;
    commit_transaction(transaction, step_timeout).await?;

    if !valid {
        return Err(TenantTransactionBoundaryError::InvalidOverview);
    }
    response_json.ok_or(TenantTransactionBoundaryError::InvalidOverview)
}

async fn append_audit(
    transaction: &mut dyn TenantOverviewTransaction,
    principal: &VerifiedPrincipal,
    now_unix_ms: u64,
    outcome: OperatorAuditOutcome,
    step_timeout: Duration,
) -> Result<(), TenantTransactionBoundaryError> {
    let role = match principal.role() {
        IdentityRole::Viewer => PolicyRole::Viewer,
        IdentityRole::Operator => PolicyRole::Operator,
        IdentityRole::Administrator => PolicyRole::Administrator,
    };
    tokio::time::timeout(
        step_timeout,
        transaction.append_audit(OperatorAuditEvent {
            tenant_id: principal.tenant_id().to_owned(),
            subject_id: principal.subject_id().to_owned(),
            role,
            occurred_at_unix_ms: now_unix_ms,
            outcome,
        }),
    )
    .await
    .map_err(|_| TenantTransactionBoundaryError::OperationTimedOut)?
    .map_err(|_| TenantTransactionBoundaryError::AuditUnavailable)
}

async fn commit_transaction(
    transaction: Box<dyn TenantOverviewTransaction + '_>,
    step_timeout: Duration,
) -> Result<(), TenantTransactionBoundaryError> {
    match tokio::time::timeout(step_timeout, transaction.commit()).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(TenantTransactionError::CommitOutcomeUnknown)) | Err(_) => {
            Err(TenantTransactionBoundaryError::CommitOutcomeUnknown)
        }
        Ok(Err(_)) => Err(TenantTransactionBoundaryError::CommitFailed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authenticated_principal::{
        authenticate_identity, IdentityAssertionVerifier, IdentityError, IdentityPolicy,
        VerifiedIdentityClaims,
    };
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };
    use ujani_enterprise_policy::operator_control_plane::{
        OperatorApprovalView, OperatorDeviceView, OperatorFleetCounts, OperatorWorkloadView,
    };

    struct AcceptVerifier;
    impl IdentityAssertionVerifier for AcceptVerifier {
        fn verify(
            &self,
            _assertion: &[u8],
            now_unix_ms: u64,
        ) -> Result<VerifiedIdentityClaims, IdentityError> {
            Ok(VerifiedIdentityClaims {
                issuer: "https://id.example.test".into(),
                audience: "ujani-enterprise-test".into(),
                subject_id: "subject-1".into(),
                tenant_id: "tenant-a".into(),
                role: IdentityRole::Administrator,
                issued_at_unix_ms: now_unix_ms.saturating_sub(1_000),
                expires_at_unix_ms: now_unix_ms.saturating_add(60_000),
                tenant_membership_verified: true,
                account_active: true,
                required_authentication_satisfied: true,
            })
        }
    }

    struct FixedAcceptVerifier;

    impl IdentityAssertionVerifier for FixedAcceptVerifier {
        fn verify(
            &self,
            _assertion: &[u8],
            _now_unix_ms: u64,
        ) -> Result<VerifiedIdentityClaims, IdentityError> {
            Ok(VerifiedIdentityClaims {
                issuer: "https://id.example.test".into(),
                audience: "ujani-enterprise-test".into(),
                subject_id: "subject-1".into(),
                tenant_id: "tenant-a".into(),
                role: IdentityRole::Administrator,
                issued_at_unix_ms: 900,
                expires_at_unix_ms: 10_000,
                tenant_membership_verified: true,
                account_active: true,
                required_authentication_satisfied: true,
            })
        }
    }

    fn principal() -> VerifiedPrincipal {
        authenticate_identity(
            &FixedAcceptVerifier,
            &IdentityPolicy {
                issuer: "https://id.example.test".into(),
                audience: "ujani-enterprise-test".into(),
            },
            b"verified-test-assertion",
            1_000,
        )
        .unwrap()
    }

    fn principal_at(now_unix_ms: u64) -> VerifiedPrincipal {
        authenticate_identity(
            &AcceptVerifier,
            &IdentityPolicy {
                issuer: "https://id.example.test".into(),
                audience: "ujani-enterprise-test".into(),
            },
            b"verified-test-assertion",
            now_unix_ms,
        )
        .unwrap()
    }

    fn valid_overview() -> OperatorOverview {
        OperatorOverview {
            schema_version: 1,
            tenant_id: "tenant-a".into(),
            generated_at_unix_ms: 1_000,
            fleet: OperatorFleetCounts {
                registered_devices: 0,
                trusted_consented_devices: 0,
                online_fresh_devices: 0,
                schedulable_devices: 0,
            },
            devices: Vec::<OperatorDeviceView>::new(),
            workloads: Vec::<OperatorWorkloadView>::new(),
            approvals: Vec::<OperatorApprovalView>::new(),
            model_inventory: Vec::new(),
            security_provider_inventory: None,
        }
    }

    struct FakeTransaction {
        tenant_id: String,
        overview: Result<OperatorOverview, TenantTransactionError>,
        audit_fails: bool,
        load_pending: bool,
        audit_pending: bool,
        commit_pending: bool,
        commit_outcome: Result<(), TenantTransactionError>,
        events: Arc<Mutex<Vec<&'static str>>>,
        audit_events: Arc<Mutex<Vec<OperatorAuditEvent>>>,
        committed: Arc<AtomicBool>,
    }

    impl Drop for FakeTransaction {
        fn drop(&mut self) {
            if !self.committed.load(Ordering::SeqCst) {
                self.events.lock().unwrap().push("rollback");
            }
        }
    }

    impl TenantOverviewTransaction for FakeTransaction {
        fn tenant_id(&self) -> &str {
            &self.tenant_id
        }

        fn load_tenant_overview<'a>(
            &'a mut self,
            _now_unix_ms: u64,
        ) -> TransactionFuture<'a, Result<OperatorOverview, TenantTransactionError>> {
            self.events.lock().unwrap().push("load");
            if self.load_pending {
                Box::pin(std::future::pending::<
                    Result<OperatorOverview, TenantTransactionError>,
                >())
            } else {
                let result = self.overview.clone();
                Box::pin(async move { result })
            }
        }

        fn append_audit<'a>(
            &'a mut self,
            event: OperatorAuditEvent,
        ) -> TransactionFuture<'a, Result<(), TenantTransactionError>> {
            self.audit_events.lock().unwrap().push(event);
            self.events.lock().unwrap().push("audit");
            let fails = self.audit_fails;
            let pending = self.audit_pending;
            if pending {
                Box::pin(std::future::pending::<Result<(), TenantTransactionError>>())
            } else {
                Box::pin(async move {
                    if fails {
                        Err(TenantTransactionError::Unavailable)
                    } else {
                        Ok(())
                    }
                })
            }
        }

        fn commit(
            self: Box<Self>,
        ) -> TransactionFuture<'static, Result<(), TenantTransactionError>> {
            Box::pin(async move {
                self.events.lock().unwrap().push("commit");
                if self.commit_pending {
                    return std::future::pending::<Result<(), TenantTransactionError>>().await;
                }
                let outcome = self.commit_outcome;
                if outcome.is_ok() {
                    self.committed.store(true, Ordering::SeqCst);
                }
                outcome
            })
        }
    }

    struct FakeFactory {
        tenant_id: String,
        overview: Result<OperatorOverview, TenantTransactionError>,
        audit_fails: bool,
        begin_fails: bool,
        load_pending: bool,
        audit_pending: bool,
        commit_pending: bool,
        commit_outcome: Result<(), TenantTransactionError>,
        events: Arc<Mutex<Vec<&'static str>>>,
        audit_events: Arc<Mutex<Vec<OperatorAuditEvent>>>,
        committed: Arc<AtomicBool>,
    }

    impl TenantOverviewTransactionFactory for FakeFactory {
        fn begin<'a>(
            &'a self,
            _principal: &'a VerifiedPrincipal,
        ) -> TransactionFuture<
            'a,
            Result<Box<dyn TenantOverviewTransaction + 'a>, TenantTransactionError>,
        > {
            if self.begin_fails {
                return Box::pin(async { Err(TenantTransactionError::Unavailable) });
            }
            let transaction: Box<dyn TenantOverviewTransaction + 'a> = Box::new(FakeTransaction {
                tenant_id: self.tenant_id.clone(),
                overview: self.overview.clone(),
                audit_fails: self.audit_fails,
                load_pending: self.load_pending,
                audit_pending: self.audit_pending,
                commit_pending: self.commit_pending,
                commit_outcome: self.commit_outcome,
                events: self.events.clone(),
                audit_events: self.audit_events.clone(),
                committed: self.committed.clone(),
            });
            Box::pin(async move { Ok(transaction) })
        }
    }

    fn factory(
        tenant_id: &str,
        overview: Result<OperatorOverview, TenantTransactionError>,
        audit_fails: bool,
    ) -> FakeFactory {
        FakeFactory {
            tenant_id: tenant_id.into(),
            overview,
            audit_fails,
            begin_fails: false,
            load_pending: false,
            audit_pending: false,
            commit_pending: false,
            commit_outcome: Ok(()),
            events: Arc::new(Mutex::new(Vec::new())),
            audit_events: Arc::new(Mutex::new(Vec::new())),
            committed: Arc::new(AtomicBool::new(false)),
        }
    }

    struct FakePrincipalVerifier {
        deny: bool,
    }

    impl AsyncOperatorPrincipalVerifier for FakePrincipalVerifier {
        fn verify_current_principal<'a>(
            &'a self,
            _session_token: &'a str,
            now_unix_ms: u64,
        ) -> TransactionFuture<'a, Result<VerifiedPrincipal, OperatorServiceError>> {
            let deny = self.deny;
            Box::pin(async move {
                if deny {
                    Err(OperatorServiceError::Unauthorized)
                } else {
                    Ok(principal_at(now_unix_ms))
                }
            })
        }
    }

    struct AcceptViewerVerifier;

    impl IdentityAssertionVerifier for AcceptViewerVerifier {
        fn verify(
            &self,
            _assertion: &[u8],
            now_unix_ms: u64,
        ) -> Result<VerifiedIdentityClaims, IdentityError> {
            Ok(VerifiedIdentityClaims {
                issuer: "https://id.example.test".into(),
                audience: "ujani-enterprise-test".into(),
                subject_id: "viewer-subject".into(),
                tenant_id: "tenant-a".into(),
                role: IdentityRole::Viewer,
                issued_at_unix_ms: now_unix_ms.saturating_sub(1_000),
                expires_at_unix_ms: now_unix_ms.saturating_add(60_000),
                tenant_membership_verified: true,
                account_active: true,
                required_authentication_satisfied: true,
            })
        }
    }

    struct FakeViewerPrincipalVerifier;

    impl AsyncOperatorPrincipalVerifier for FakeViewerPrincipalVerifier {
        fn verify_current_principal<'a>(
            &'a self,
            _session_token: &'a str,
            now_unix_ms: u64,
        ) -> TransactionFuture<'a, Result<VerifiedPrincipal, OperatorServiceError>> {
            Box::pin(async move {
                authenticate_identity(
                    &AcceptViewerVerifier,
                    &IdentityPolicy {
                        issuer: "https://id.example.test".into(),
                        audience: "ujani-enterprise-test".into(),
                    },
                    b"verified-viewer-test-assertion",
                    now_unix_ms,
                )
                .map_err(|_| OperatorServiceError::Unauthorized)
            })
        }
    }

    struct NoopTelemetry;

    impl crate::DeviceTelemetryIngestService for NoopTelemetry {
        fn ingest<'a>(
            &'a self,
            _request: crate::DeviceTelemetryHttpRequest,
        ) -> Pin<Box<dyn Future<Output = Result<(), crate::DeviceTelemetryServiceError>> + Send + 'a>>
        {
            Box::pin(async { Ok(()) })
        }
    }

    #[test]
    fn overview_validation_precedes_serialization() {
        let source = include_str!("tenant_transaction.rs");
        let start = source
            .find("pub async fn read_audited_tenant_overview")
            .expect("audited overview boundary exists");
        let end = source[start..]
            .find("\nasync fn append_audit")
            .map(|offset| start + offset)
            .expect("audited overview boundary has an end");
        let body = &source[start..end];
        let validation = body
            .find("validate_operator_overview(&overview, now_unix_ms)")
            .expect("structural validation is required");
        let serialization = body
            .find("overview.to_json()")
            .expect("bounded JSON serialization is required");
        assert!(
            validation < serialization,
            "tenant and resource validation must happen before JSON serialization"
        );
    }

    #[tokio::test]
    async fn async_http_service_commits_audited_overview_before_returning_json() {
        let f = factory("tenant-a", Ok(valid_overview()), false);
        let events = f.events.clone();
        let service = TenantOverviewHttpService::new(FakePrincipalVerifier { deny: false }, f);
        let body = service
            .get_overview_json("verified-session", 1_000)
            .await
            .unwrap();
        assert!(body.contains("tenant-a"));
        assert_eq!(*events.lock().unwrap(), vec!["load", "audit", "commit"]);
    }

    #[tokio::test]
    async fn async_http_service_rejects_invalid_session_before_beginning_transaction() {
        let f = factory("tenant-a", Ok(valid_overview()), false);
        let events = f.events.clone();
        let service = TenantOverviewHttpService::new(FakePrincipalVerifier { deny: true }, f);
        assert_eq!(
            service.get_overview_json("invalid-session", 1_000).await,
            Err(OperatorServiceError::Unauthorized)
        );
        assert!(events.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn stalled_begin_is_cancelled_and_never_yields_a_transaction() {
        use std::future::pending;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        struct BeginGuard(Arc<AtomicBool>);
        impl Drop for BeginGuard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        struct StalledFactory(Arc<AtomicBool>);
        impl TenantOverviewTransactionFactory for StalledFactory {
            fn begin<'a>(
                &'a self,
                _principal: &'a VerifiedPrincipal,
            ) -> TransactionFuture<
                'a,
                Result<Box<dyn TenantOverviewTransaction + 'a>, TenantTransactionError>,
            > {
                let guard = BeginGuard(Arc::clone(&self.0));
                Box::pin(async move {
                    let _guard = guard;
                    pending::<Result<Box<dyn TenantOverviewTransaction + 'a>, TenantTransactionError>>().await
                })
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let factory = StalledFactory(Arc::clone(&dropped));
        let result = read_audited_tenant_overview(&factory, &principal(), 1_000).await;
        assert_eq!(
            result,
            Err(TenantTransactionBoundaryError::OperationTimedOut)
        );
        assert!(
            dropped.load(Ordering::SeqCst),
            "timed-out begin future must be dropped"
        );
    }

    #[tokio::test]
    async fn transaction_begin_failure_fails_closed_without_loading_or_auditing() {
        let mut f = factory("tenant-a", Ok(valid_overview()), false);
        f.begin_fails = true;
        let result = read_audited_tenant_overview(&f, &principal(), 1_000).await;
        assert_eq!(
            result,
            Err(TenantTransactionBoundaryError::RepositoryUnavailable)
        );
        assert!(
            f.events.lock().unwrap().is_empty(),
            "a failed transaction begin must not load tenant data or append an audit event"
        );
    }

    #[tokio::test]
    async fn successful_read_is_audited_and_committed_before_return() {
        let f = factory("tenant-a", Ok(valid_overview()), false);
        let audit_events = f.audit_events.clone();
        let verified_principal = principal();
        let result = read_audited_tenant_overview(&f, &verified_principal, 1_000).await;
        assert!(result.is_ok());
        assert_eq!(*f.events.lock().unwrap(), vec!["load", "audit", "commit"]);

        let recorded = audit_events.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].tenant_id, verified_principal.tenant_id());
        assert_eq!(recorded[0].subject_id, verified_principal.subject_id());
        assert_eq!(recorded[0].role, PolicyRole::Administrator);
        assert_eq!(recorded[0].occurred_at_unix_ms, 1_000);
        assert_eq!(recorded[0].outcome, OperatorAuditOutcome::ReadSucceeded);
    }

    #[tokio::test]
    async fn repository_failure_is_audited_and_committed_before_error() {
        let f = factory("tenant-a", Err(TenantTransactionError::Unavailable), false);
        let audit_events = f.audit_events.clone();
        let verified_principal = principal();
        let result = read_audited_tenant_overview(&f, &verified_principal, 1_000).await;
        assert_eq!(
            result,
            Err(TenantTransactionBoundaryError::RepositoryUnavailable)
        );
        assert_eq!(*f.events.lock().unwrap(), vec!["load", "audit", "commit"]);

        let recorded = audit_events.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].tenant_id, verified_principal.tenant_id());
        assert_eq!(recorded[0].subject_id, verified_principal.subject_id());
        assert_eq!(recorded[0].outcome, OperatorAuditOutcome::RepositoryDenied);
    }

    #[tokio::test]
    async fn audit_failure_rolls_back_and_never_returns_overview() {
        let f = factory("tenant-a", Ok(valid_overview()), true);
        let result = read_audited_tenant_overview(&f, &principal(), 1_000).await;
        assert_eq!(
            result,
            Err(TenantTransactionBoundaryError::AuditUnavailable)
        );
        assert_eq!(*f.events.lock().unwrap(), vec!["load", "audit", "rollback"]);
    }

    #[tokio::test]
    async fn stalled_overview_read_times_out_and_rolls_back_transaction() {
        let mut f = factory("tenant-a", Ok(valid_overview()), false);
        f.load_pending = true;
        let events = f.events.clone();
        let result = read_audited_tenant_overview(&f, &principal(), 1_000).await;
        assert_eq!(
            result,
            Err(TenantTransactionBoundaryError::OperationTimedOut)
        );
        assert_eq!(*events.lock().unwrap(), vec!["load", "rollback"]);
    }

    #[tokio::test]
    async fn stalled_audit_append_times_out_and_rolls_back_transaction() {
        let mut f = factory("tenant-a", Ok(valid_overview()), false);
        f.audit_pending = true;
        let events = f.events.clone();
        let result = read_audited_tenant_overview(&f, &principal(), 1_000).await;
        assert_eq!(
            result,
            Err(TenantTransactionBoundaryError::OperationTimedOut)
        );
        assert_eq!(*events.lock().unwrap(), vec!["load", "audit", "rollback"]);
    }

    #[tokio::test]
    async fn ambiguous_commit_never_returns_overview_or_claims_success() {
        let mut f = factory("tenant-a", Ok(valid_overview()), false);
        f.commit_outcome = Err(TenantTransactionError::CommitOutcomeUnknown);
        let events = f.events.clone();
        let result = read_audited_tenant_overview(&f, &principal(), 1_000).await;
        assert_eq!(
            result,
            Err(TenantTransactionBoundaryError::CommitOutcomeUnknown)
        );
        assert_eq!(
            *events.lock().unwrap(),
            vec!["load", "audit", "commit", "rollback"]
        );
    }

    #[tokio::test]
    async fn stalled_commit_is_reported_as_ambiguous_not_as_failure_or_success() {
        let mut f = factory("tenant-a", Ok(valid_overview()), false);
        f.commit_pending = true;
        let events = f.events.clone();
        let result = read_audited_tenant_overview(&f, &principal(), 1_000).await;
        assert_eq!(
            result,
            Err(TenantTransactionBoundaryError::CommitOutcomeUnknown)
        );
        assert_eq!(
            *events.lock().unwrap(),
            vec!["load", "audit", "commit", "rollback"]
        );
    }

    #[tokio::test]
    async fn cancellation_drops_uncommitted_transaction_for_rollback() {
        let mut f = factory("tenant-a", Ok(valid_overview()), false);
        f.load_pending = true;
        let events = f.events.clone();
        let task = tokio::spawn(async move {
            read_audited_tenant_overview_with_timeout(
                &f,
                &principal(),
                1_000,
                Duration::from_secs(60),
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if events.lock().unwrap().contains(&"load") {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("overview load must begin before cancellation");
        task.abort();
        match task.await {
            Err(error) => assert!(error.is_cancelled()),
            Ok(_) => panic!("aborted transaction task must end by cancellation"),
        }
        assert_eq!(*events.lock().unwrap(), vec!["load", "rollback"]);
    }

    struct BeginFutureDropProbe(Arc<AtomicBool>);

    impl Drop for BeginFutureDropProbe {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    struct PendingBeginFactory {
        started: Arc<AtomicBool>,
        dropped: Arc<AtomicBool>,
    }

    impl TenantOverviewTransactionFactory for PendingBeginFactory {
        fn begin<'a>(
            &'a self,
            _principal: &'a VerifiedPrincipal,
        ) -> TransactionFuture<
            'a,
            Result<Box<dyn TenantOverviewTransaction + 'a>, TenantTransactionError>,
        > {
            let started = Arc::clone(&self.started);
            let dropped = Arc::clone(&self.dropped);
            Box::pin(async move {
                let _drop_probe = BeginFutureDropProbe(dropped);
                started.store(true, Ordering::SeqCst);
                std::future::pending::<
                    Result<Box<dyn TenantOverviewTransaction + 'a>, TenantTransactionError>,
                >()
                .await
            })
        }
    }

    #[tokio::test]
    async fn stalled_begin_times_out_and_drops_the_pending_factory_future() {
        let factory = PendingBeginFactory {
            started: Arc::new(AtomicBool::new(false)),
            dropped: Arc::new(AtomicBool::new(false)),
        };
        let result = read_audited_tenant_overview(&factory, &principal(), 1_000).await;
        assert_eq!(
            result,
            Err(TenantTransactionBoundaryError::OperationTimedOut)
        );
        assert!(factory.started.load(Ordering::SeqCst));
        assert!(factory.dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn caller_cancellation_drops_the_pending_transaction_begin_future() {
        let factory = PendingBeginFactory {
            started: Arc::new(AtomicBool::new(false)),
            dropped: Arc::new(AtomicBool::new(false)),
        };
        let started = Arc::clone(&factory.started);
        let dropped = Arc::clone(&factory.dropped);
        let task = tokio::spawn(async move {
            read_audited_tenant_overview_with_timeout(
                &factory,
                &principal(),
                1_000,
                Duration::from_secs(60),
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            while !started.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("transaction begin should start");
        task.abort();
        match task.await {
            Err(error) => assert!(error.is_cancelled()),
            Ok(_) => panic!("aborted transaction task must end by cancellation"),
        }
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn cancellation_during_audit_append_rolls_back_before_returning() {
        let mut f = factory("tenant-a", Ok(valid_overview()), false);
        f.audit_pending = true;
        let events = f.events.clone();
        let task = tokio::spawn(async move {
            read_audited_tenant_overview_with_timeout(
                &f,
                &principal(),
                1_000,
                Duration::from_secs(60),
            )
            .await
        });

        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if events.lock().unwrap().contains(&"audit") {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("audit append must begin before cancellation");

        task.abort();
        match task.await {
            Err(error) => assert!(error.is_cancelled()),
            Ok(_) => panic!("aborted transaction task must end by cancellation"),
        }
        assert_eq!(*events.lock().unwrap(), vec!["load", "audit", "rollback"]);
    }

    #[tokio::test]
    async fn cancellation_during_commit_drops_transaction_without_claiming_success() {
        let mut f = factory("tenant-a", Ok(valid_overview()), false);
        f.commit_pending = true;
        let events = f.events.clone();
        let task = tokio::spawn(async move {
            read_audited_tenant_overview_with_timeout(
                &f,
                &principal(),
                1_000,
                Duration::from_secs(60),
            )
            .await
        });

        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if events.lock().unwrap().contains(&"commit") {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("commit must begin before cancellation");

        task.abort();
        match task.await {
            Err(error) => assert!(error.is_cancelled()),
            Ok(_) => panic!("aborted transaction task must end by cancellation"),
        }
        assert_eq!(
            *events.lock().unwrap(),
            vec!["load", "audit", "commit", "rollback"]
        );
    }

    #[tokio::test]
    async fn mismatched_transaction_tenant_is_rejected_before_query() {
        let f = factory("tenant-b", Ok(valid_overview()), false);
        let result = read_audited_tenant_overview(&f, &principal(), 1_000).await;
        assert_eq!(
            result,
            Err(TenantTransactionBoundaryError::TenantContextMismatch)
        );
        assert_eq!(*f.events.lock().unwrap(), vec!["rollback"]);
    }

    #[tokio::test]
    async fn expired_principal_is_rejected_before_opening_a_transaction() {
        let f = factory("tenant-a", Ok(valid_overview()), false);
        let result = read_audited_tenant_overview(&f, &principal(), 10_000).await;
        assert_eq!(
            result,
            Err(TenantTransactionBoundaryError::PrincipalExpired)
        );
        assert!(f.events.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn cross_tenant_overview_is_audited_and_committed_but_never_returned() {
        let mut overview = valid_overview();
        overview.tenant_id = "tenant-b".into();
        let f = factory("tenant-a", Ok(overview), false);
        let audit_events = f.audit_events.clone();
        let verified_principal = principal();
        let result = read_audited_tenant_overview(&f, &verified_principal, 1_000).await;
        assert_eq!(result, Err(TenantTransactionBoundaryError::InvalidOverview));
        assert_eq!(*f.events.lock().unwrap(), vec!["load", "audit", "commit"]);

        let recorded = audit_events.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].tenant_id, verified_principal.tenant_id());
        assert_eq!(recorded[0].subject_id, verified_principal.subject_id());
        assert_eq!(recorded[0].occurred_at_unix_ms, 1_000);
        assert_eq!(recorded[0].outcome, OperatorAuditOutcome::InvalidOverview);
    }

    #[tokio::test]
    async fn definite_commit_failure_never_returns_the_overview() {
        let mut f = factory("tenant-a", Ok(valid_overview()), false);
        f.commit_outcome = Err(TenantTransactionError::Unavailable);
        let events = f.events.clone();
        let result = read_audited_tenant_overview(&f, &principal(), 1_000).await;
        assert_eq!(result, Err(TenantTransactionBoundaryError::CommitFailed));
        assert_eq!(
            *events.lock().unwrap(),
            vec!["load", "audit", "commit", "rollback"]
        );
    }

    #[tokio::test]
    async fn composed_router_ignores_forged_tenant_and_role_hints() {
        use axum::body::{to_bytes, Body};
        use axum::http::{header::COOKIE, Request, StatusCode};
        use tower::ServiceExt;

        let now_unix_ms = crate::current_unix_time_ms().expect("system clock is available");
        let mut f = factory("tenant-a", Ok(valid_overview()), false);
        if let Ok(overview) = &mut f.overview {
            overview.generated_at_unix_ms = now_unix_ms;
        }
        let events = f.events.clone();
        let audit_events = f.audit_events.clone();
        let cookie = format!("__Host-ujani_operator_session=01020304.{}", "ab".repeat(32));
        let app = router_with_tenant_overview_and_device_telemetry(
            FakeViewerPrincipalVerifier,
            f,
            Arc::new(NoopTelemetry),
        );
        let request = Request::builder()
            .method("GET")
            .uri(crate::OPERATOR_OVERVIEW_PATH)
            .header(COOKIE, cookie)
            .header("x-tenant-id", "tenant-b")
            .header("x-operator-role", "administrator")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(
            response.into_body(),
            crate::MAX_OPERATOR_OVERVIEW_RESPONSE_BYTES,
        )
        .await
        .unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.contains("tenant-a"));
        assert!(!body.contains("tenant-b"));
        assert_eq!(
            *events.lock().unwrap(),
            vec!["load", "audit", "commit"],
            "the tenant transaction must use only the verified principal, even when the router also exposes telemetry"
        );
        let recorded = audit_events.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(
            recorded[0].role,
            PolicyRole::Viewer,
            "a forged administrator header must not elevate the verified viewer principal"
        );
    }

    #[tokio::test]
    async fn composed_router_rejects_caller_supplied_tenant_query_before_identity_or_transaction() {
        use axum::body::Body;
        use axum::http::{header::COOKIE, Request, StatusCode};
        use tower::ServiceExt;

        let f = factory("tenant-a", Ok(valid_overview()), false);
        let events = f.events.clone();
        let cookie = format!("__Host-ujani_operator_session=01020304.{}", "ab".repeat(32));
        let app = router_with_tenant_overview_and_device_telemetry(
            FakePrincipalVerifier { deny: false },
            f,
            Arc::new(NoopTelemetry),
        );
        let request = Request::builder()
            .method("GET")
            .uri(format!(
                "{}?tenant_id=tenant-b&role=administrator",
                crate::OPERATOR_OVERVIEW_PATH
            ))
            .header(COOKIE, cookie)
            .header("x-tenant-id", "tenant-b")
            .header("x-operator-role", "administrator")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(
            events.lock().unwrap().is_empty(),
            "query-string authority hints must be rejected before identity verification or tenant transaction work"
        );
    }

    #[tokio::test]
    async fn authenticated_http_route_commits_tenant_audit_before_returning_overview() {
        use axum::body::{to_bytes, Body};
        use axum::http::{header::COOKIE, Request, StatusCode};
        use tower::ServiceExt;

        let now_unix_ms = crate::current_unix_time_ms().expect("system clock is available");
        let mut f = factory("tenant-a", Ok(valid_overview()), false);
        if let Ok(overview) = &mut f.overview {
            overview.generated_at_unix_ms = now_unix_ms;
        }
        let events = f.events.clone();
        let service = TenantOverviewHttpService::new(FakePrincipalVerifier { deny: false }, f);
        let cookie = format!("__Host-ujani_operator_session=01020304.{}", "ab".repeat(32));
        let request = Request::builder()
            .method("GET")
            .uri(crate::OPERATOR_OVERVIEW_PATH)
            .header(COOKIE, cookie)
            .body(Body::empty())
            .unwrap();

        let response = crate::router_with_async_overview_service(Arc::new(service))
            .oneshot(request)
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(
            response.into_body(),
            crate::MAX_OPERATOR_OVERVIEW_RESPONSE_BYTES,
        )
        .await
        .unwrap();
        assert!(std::str::from_utf8(&body).unwrap().contains("tenant-a"));
        assert_eq!(
            *events.lock().unwrap(),
            vec!["load", "audit", "commit"],
            "the HTTP response must not be returned before the tenant-scoped audit transaction commits"
        );
    }

    #[tokio::test]
    async fn authenticated_http_route_rejects_mismatched_transaction_tenant_without_querying() {
        use axum::body::{to_bytes, Body};
        use axum::http::{header::COOKIE, Request, StatusCode};
        use tower::ServiceExt;

        let f = factory("tenant-b", Ok(valid_overview()), false);
        let events = f.events.clone();
        let service = TenantOverviewHttpService::new(FakePrincipalVerifier { deny: false }, f);
        let cookie = format!("__Host-ujani_operator_session=01020304.{}", "ab".repeat(32));
        let request = Request::builder()
            .method("GET")
            .uri(crate::OPERATOR_OVERVIEW_PATH)
            .header(COOKIE, cookie)
            .body(Body::empty())
            .unwrap();

        let response = crate::router_with_async_overview_service(Arc::new(service))
            .oneshot(request)
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(
            response.into_body(),
            crate::MAX_OPERATOR_OVERVIEW_RESPONSE_BYTES,
        )
        .await
        .unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.contains("service_unavailable"));
        assert!(!body.contains("tenant-a"));
        assert!(!body.contains("tenant-b"));
        assert_eq!(
            *events.lock().unwrap(),
            vec!["rollback"],
            "a transaction bound to another tenant must be rolled back before any query, audit append or response"
        );
    }

    #[tokio::test]
    async fn authenticated_http_route_fails_closed_when_audit_append_fails() {
        use axum::body::{to_bytes, Body};
        use axum::http::{header::COOKIE, Request, StatusCode};
        use tower::ServiceExt;

        let now_unix_ms = crate::current_unix_time_ms().expect("system clock is available");
        let mut f = factory("tenant-a", Ok(valid_overview()), true);
        if let Ok(overview) = &mut f.overview {
            overview.generated_at_unix_ms = now_unix_ms;
        }
        let events = f.events.clone();
        let service = TenantOverviewHttpService::new(FakePrincipalVerifier { deny: false }, f);
        let cookie = format!("__Host-ujani_operator_session=01020304.{}", "ab".repeat(32));
        let request = Request::builder()
            .method("GET")
            .uri(crate::OPERATOR_OVERVIEW_PATH)
            .header(COOKIE, cookie)
            .body(Body::empty())
            .unwrap();

        let response = crate::router_with_async_overview_service(Arc::new(service))
            .oneshot(request)
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(
            response.into_body(),
            crate::MAX_OPERATOR_OVERVIEW_RESPONSE_BYTES,
        )
        .await
        .unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.contains("service_unavailable"));
        assert!(
            !body.contains("tenant-a"),
            "failed audit must not disclose overview data"
        );
        assert_eq!(
            *events.lock().unwrap(),
            vec!["load", "audit", "rollback"],
            "audit failure must prevent commit and cause transaction rollback before HTTP response"
        );
    }

    #[tokio::test]
    async fn authenticated_http_route_rejects_identity_before_opening_tenant_transaction() {
        use axum::body::{to_bytes, Body};
        use axum::http::{header::COOKIE, Request, StatusCode};
        use tower::ServiceExt;

        let f = factory("tenant-a", Ok(valid_overview()), false);
        let events = f.events.clone();
        let service = TenantOverviewHttpService::new(FakePrincipalVerifier { deny: true }, f);
        let cookie = format!("__Host-ujani_operator_session=01020304.{}", "ab".repeat(32));
        let request = Request::builder()
            .method("GET")
            .uri(crate::OPERATOR_OVERVIEW_PATH)
            .header(COOKIE, cookie)
            .body(Body::empty())
            .unwrap();

        let response = crate::router_with_async_overview_service(Arc::new(service))
            .oneshot(request)
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let body = to_bytes(
            response.into_body(),
            crate::MAX_OPERATOR_OVERVIEW_RESPONSE_BYTES,
        )
        .await
        .unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.contains("unauthorized"));
        assert!(!body.contains("tenant-a"));
        assert!(
            events.lock().unwrap().is_empty(),
            "identity rejection must happen before tenant transaction begin, query, audit or commit"
        );
    }

    #[tokio::test]
    async fn authenticated_http_route_fails_closed_when_transaction_begin_times_out() {
        use axum::body::{to_bytes, Body};
        use axum::http::{header::COOKIE, Request, StatusCode};
        use tower::ServiceExt;

        let factory = PendingBeginFactory {
            started: Arc::new(AtomicBool::new(false)),
            dropped: Arc::new(AtomicBool::new(false)),
        };
        let started = Arc::clone(&factory.started);
        let dropped = Arc::clone(&factory.dropped);
        let service = TenantOverviewHttpService::new(
            FakePrincipalVerifier { deny: false },
            factory,
        );
        let cookie = format!("__Host-ujani_operator_session=01020304.{}", "ab".repeat(32));
        let request = Request::builder()
            .method("GET")
            .uri(crate::OPERATOR_OVERVIEW_PATH)
            .header(COOKIE, cookie)
            .body(Body::empty())
            .unwrap();

        let response = crate::router_with_async_overview_service(Arc::new(service))
            .oneshot(request)
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(
            response.into_body(),
            crate::MAX_OPERATOR_OVERVIEW_RESPONSE_BYTES,
        )
        .await
        .unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.contains("service_unavailable"));
        assert!(!body.contains("tenant-a"));
        assert!(started.load(Ordering::SeqCst));
        assert!(
            dropped.load(Ordering::SeqCst),
            "timed-out begin future must be dropped before the HTTP request fails"
        );
    }

}
