//! Server-side identity and tenant-transaction boundary for the customer-hosted host.
//!
//! This is a provider-neutral seam, not an OIDC implementation. The injected
//! verifier must validate the signed identity assertion, issuer, audience,
//! nonce/state, key status/rotation, tenant membership, account status and
//! required MFA/conditional-access policy. Request headers, URL parameters and
//! JSON fields are never identity authority.

use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Bound authoritative directory latency; a timed-out lookup fails closed.
const MEMBERSHIP_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

pub const MAX_IDENTITY_FIELD_BYTES: usize = 128;
pub const MAX_IDP_SUBJECT_BYTES: usize = 512;
pub const MAX_IDENTITY_TTL_MS: u64 = 15 * 60 * 1000;
pub const MAX_CLOCK_SKEW_MS: u64 = 30_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperatorRole {
    Viewer,
    Operator,
    Administrator,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedIdentityClaims {
    pub issuer: String,
    pub audience: String,
    pub subject_id: String,
    pub tenant_id: String,
    pub role: OperatorRole,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    /// Set only after the adapter verifies active tenant membership.
    pub tenant_membership_verified: bool,
    /// Set only after the adapter verifies the account is active.
    pub account_active: bool,
    /// Set only after the adapter verifies the configured authentication policy.
    pub required_authentication_satisfied: bool,
}

/// Trust boundary implemented by the selected customer identity adapter.
/// Implementations must reject invalid signatures, issuer/audience mismatch,
/// nonce/state replay, revoked keys/accounts and stale membership. Key refresh
/// must be bounded and performed without accepting an unknown signing key.
pub trait IdentityAssertionVerifier: Send + Sync {
    fn verify(
        &self,
        assertion: &[u8],
        now_unix_ms: u64,
    ) -> Result<VerifiedIdentityClaims, IdentityError>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityPolicy {
    pub issuer: String,
    pub audience: String,
}

/// Fields are private so request handlers cannot construct a principal from
/// caller-supplied tenant or role values. Only authenticate_identity can mint it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPrincipal {
    subject_id: String,
    tenant_id: String,
    role: OperatorRole,
    expires_at_unix_ms: u64,
}

impl VerifiedPrincipal {
    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }
    pub fn role(&self) -> OperatorRole {
        self.role
    }
    pub fn expires_at_unix_ms(&self) -> u64 {
        self.expires_at_unix_ms
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityError {
    InvalidAssertion,
    IssuerOrAudienceMismatch,
    InvalidIdentityClaims,
    MembershipNotVerified,
    AccountInactive,
    AuthenticationPolicyNotSatisfied,
    ExpiredOrExcessiveLifetime,
}

fn bounded_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTITY_FIELD_BYTES
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@' | b':'))
}

fn bounded_idp_subject(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDP_SUBJECT_BYTES
        && !value.chars().any(char::is_control)
}

fn bounded_database_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTITY_FIELD_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

/// Validate a DNS name or IP-literal authority and its optional TCP port.
fn valid_https_authority(authority: &str) -> bool {
    if authority.is_empty() || authority.contains('@') || authority.contains('%') {
        return false;
    }

    let port = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((address, suffix)) = bracketed.split_once(']') else {
            return false;
        };
        if address.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if suffix.is_empty() {
            None
        } else if let Some(value) = suffix.strip_prefix(':') {
            Some(value)
        } else {
            return false;
        }
    } else {
        if authority.matches(':').count() > 1 {
            return false;
        }
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        if host.is_empty() || (host.parse::<std::net::Ipv4Addr>().is_err() && !valid_dns_host(host))
        {
            return false;
        }
        port
    };

    match port {
        None => true,
        Some(value) => {
            !value.is_empty()
                && value.bytes().all(|byte| byte.is_ascii_digit())
                && value.parse::<u16>().is_ok_and(|port| port != 0)
        }
    }
}

fn valid_dns_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return false;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && label
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    }) && !labels
        .iter()
        .all(|label| label.bytes().all(|byte| byte.is_ascii_digit()))
}
/// Customer identity providers must use an exact HTTPS issuer. Reject URL
/// user-info, malformed DNS/IP authorities, invalid ports, query/fragment
/// components and control/whitespace characters here; the concrete OIDC
/// adapter must still parse and validate discovery metadata.
fn valid_https_issuer(value: &str) -> bool {
    let Some(authority_and_path) = value.strip_prefix("https://") else {
        return false;
    };
    let authority = authority_and_path
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    valid_https_authority(authority)
        && value.len() <= 2_048
        && !value.chars().any(|character| {
            character.is_ascii_control()
                || character.is_ascii_whitespace()
                || matches!(character, '?' | '#' | '\\')
        })
}

fn valid_identity_policy(policy: &IdentityPolicy) -> bool {
    valid_https_issuer(&policy.issuer)
        && !policy.audience.trim().is_empty()
        && policy.audience.len() <= 2_048
        && !policy.audience.chars().any(char::is_control)
}

/// Create a principal only from a successful server-side verifier result.
pub fn authenticate_identity<V: IdentityAssertionVerifier>(
    verifier: &V,
    policy: &IdentityPolicy,
    assertion: &[u8],
    now_unix_ms: u64,
) -> Result<VerifiedPrincipal, IdentityError> {
    if assertion.is_empty() || assertion.len() > 16 * 1024 {
        return Err(IdentityError::InvalidAssertion);
    }
    if !valid_identity_policy(policy) {
        return Err(IdentityError::IssuerOrAudienceMismatch);
    }
    let claims = verifier.verify(assertion, now_unix_ms)?;
    if claims.issuer.is_empty()
        || claims.audience.is_empty()
        || claims.issuer.len() > 2_048
        || claims.audience.len() > 2_048
        || claims.issuer != policy.issuer
        || claims.audience != policy.audience
    {
        return Err(IdentityError::IssuerOrAudienceMismatch);
    }
    if !bounded_identifier(&claims.subject_id) || !bounded_identifier(&claims.tenant_id) {
        return Err(IdentityError::InvalidIdentityClaims);
    }
    if !claims.tenant_membership_verified {
        return Err(IdentityError::MembershipNotVerified);
    }
    if !claims.account_active {
        return Err(IdentityError::AccountInactive);
    }
    if !claims.required_authentication_satisfied {
        return Err(IdentityError::AuthenticationPolicyNotSatisfied);
    }
    if claims.issued_at_unix_ms > now_unix_ms.saturating_add(MAX_CLOCK_SKEW_MS)
        || claims.expires_at_unix_ms <= now_unix_ms
        || claims.expires_at_unix_ms <= claims.issued_at_unix_ms
        || claims
            .expires_at_unix_ms
            .saturating_sub(claims.issued_at_unix_ms)
            > MAX_IDENTITY_TTL_MS
    {
        return Err(IdentityError::ExpiredOrExcessiveLifetime);
    }
    Ok(VerifiedPrincipal {
        subject_id: claims.subject_id,
        tenant_id: claims.tenant_id,
        role: claims.role,
        expires_at_unix_ms: claims.expires_at_unix_ms.min(now_unix_ms.saturating_add(
            ujani_enterprise_policy::operator_control_plane::OPERATOR_SESSION_MAX_TTL_MS,
        )),
    })
}

/// Authoritative membership returned by the customer-controlled tenant directory.
/// The tenant and role come from this store, never from browser claims or an
/// untrusted tenant/role claim inside an identity token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveOperatorMembership {
    /// UJANI's tenant identifier, resolved from the authoritative directory.
    pub tenant_id: String,
    /// Tenant-local UJANI subject key used by policy and audit records.
    pub subject_id: String,
    /// Exact immutable subject value from the verified IdP assertion.
    pub idp_subject: String,
    pub role: OperatorRole,
}

/// Durable membership lookup. Implementations must bind the immutable IdP
/// issuer+subject pair to exactly one active tenant membership and current
/// role, return both the tenant-local UJANI subject key and original IdP subject,
/// apply account/tenant suspension immediately, and fail closed on outage.
pub trait OperatorMembershipRepository: Send + Sync {
    /// Resolve membership asynchronously so customer-hosted PostgreSQL adapters can
    /// use cancellation-aware database I/O instead of blocking a Tokio worker.
    fn find_active_membership<'a>(
        &'a self,
        issuer: &'a str,
        idp_subject: &'a str,
        now_unix_ms: u64,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<Option<ActiveOperatorMembership>, MembershipRepositoryError>>
                + Send
                + 'a,
        >,
    >;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MembershipRepositoryError {
    Unavailable,
    IntegrityFailure,
    AmbiguousMembership,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionNonceError {
    Unavailable,
}

/// Cryptographically secure, OS-backed nonce source supplied by the customer
/// host. Production implementations must use the operating system CSPRNG.
pub trait SessionNonceSource: Send + Sync {
    fn next_nonce(&self) -> Result<[u8; 16], SessionNonceError>;
}

/// Production-ready nonce source backed by the operating system CSPRNG.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsSessionNonceSource;

impl SessionNonceSource for OsSessionNonceSource {
    fn next_nonce(&self) -> Result<[u8; 16], SessionNonceError> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| SessionNonceError::Unavailable)?;
        if nonce.iter().all(|byte| *byte == 0) {
            return Err(SessionNonceError::Unavailable);
        }
        Ok(nonce)
    }
}
/// Clock source used for identity validation and final session issuance.
/// The clock is sampled again after asynchronous membership lookup so a slow
/// directory cannot cause an already-expired assertion to mint a session.
pub trait IdentityClock: Send + Sync {
    fn now_unix_ms(&self) -> Result<u64, IdentityClockError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityClockError {
    Unavailable,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemIdentityClock;

impl IdentityClock for SystemIdentityClock {
    fn now_unix_ms(&self) -> Result<u64, IdentityClockError> {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| IdentityClockError::Unavailable)?
            .as_millis();
        u64::try_from(millis).map_err(|_| IdentityClockError::Unavailable)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentitySessionError {
    Identity(IdentityError),
    MembershipUnavailable,
    MembershipLookupTimedOut,
    MembershipNotFound,
    MembershipMismatch,
    InvalidMembership,
    NonceUnavailable,
    InvalidNonce,
    SessionSigningUnavailable,
    ClockUnavailable,
}

/// Resolve authoritative membership with a hard upper bound. Dropping the
/// timed-out future must cancel adapter I/O and release its transaction/connection.
async fn find_active_membership_with_timeout<'a, M>(
    membership: &'a M,
    issuer: &'a str,
    idp_subject: &'a str,
    now_unix_ms: u64,
    timeout: Duration,
) -> Result<Option<ActiveOperatorMembership>, IdentitySessionError>
where
    M: OperatorMembershipRepository,
{
    let lookup = tokio::time::timeout(
        timeout,
        membership.find_active_membership(issuer, idp_subject, now_unix_ms),
    )
    .await
    .map_err(|_| IdentitySessionError::MembershipLookupTimedOut)?;
    lookup.map_err(|error| match error {
        MembershipRepositoryError::AmbiguousMembership => IdentitySessionError::MembershipMismatch,
        MembershipRepositoryError::Unavailable | MembershipRepositoryError::IntegrityFailure => {
            IdentitySessionError::MembershipUnavailable
        }
    })
}

/// Authenticate the IdP assertion, resolve tenant and role from the authoritative
/// membership repository, then mint a short-lived session using the injected
/// protected MAC provider. No caller-supplied tenant or role is accepted.
pub async fn issue_operator_session<V, M, N, P, C>(
    verifier: &V,
    membership: &M,
    nonce_source: &N,
    session_signer: &ujani_enterprise_policy::operator_control_plane::OperatorSessionProviderVerifier<P>,
    policy: &IdentityPolicy,
    assertion: &[u8],
    clock: &C,
) -> Result<String, IdentitySessionError>
where
    V: IdentityAssertionVerifier,
    M: OperatorMembershipRepository,
    N: SessionNonceSource,
    P: ujani_enterprise_policy::operator_control_plane::OperatorSessionMacProvider,
    C: IdentityClock,
{
    let now_unix_ms = clock
        .now_unix_ms()
        .map_err(|_| IdentitySessionError::ClockUnavailable)?;
    if assertion.is_empty() || assertion.len() > 16 * 1024 {
        return Err(IdentitySessionError::Identity(
            IdentityError::InvalidAssertion,
        ));
    }
    if !valid_identity_policy(policy) {
        return Err(IdentitySessionError::Identity(
            IdentityError::IssuerOrAudienceMismatch,
        ));
    }

    let claims = verifier
        .verify(assertion, now_unix_ms)
        .map_err(IdentitySessionError::Identity)?;
    if claims.issuer != policy.issuer || claims.audience != policy.audience {
        return Err(IdentitySessionError::Identity(
            IdentityError::IssuerOrAudienceMismatch,
        ));
    }
    if !bounded_idp_subject(&claims.subject_id) {
        return Err(IdentitySessionError::Identity(
            IdentityError::InvalidIdentityClaims,
        ));
    }
    if !claims.account_active {
        return Err(IdentitySessionError::Identity(
            IdentityError::AccountInactive,
        ));
    }
    if !claims.required_authentication_satisfied {
        return Err(IdentitySessionError::Identity(
            IdentityError::AuthenticationPolicyNotSatisfied,
        ));
    }
    if claims.issued_at_unix_ms > now_unix_ms.saturating_add(MAX_CLOCK_SKEW_MS)
        || claims.expires_at_unix_ms <= now_unix_ms
        || claims.expires_at_unix_ms <= claims.issued_at_unix_ms
        || claims
            .expires_at_unix_ms
            .saturating_sub(claims.issued_at_unix_ms)
            > MAX_IDENTITY_TTL_MS
    {
        return Err(IdentitySessionError::Identity(
            IdentityError::ExpiredOrExcessiveLifetime,
        ));
    }

    let resolved = find_active_membership_with_timeout(
        membership,
        &claims.issuer,
        &claims.subject_id,
        now_unix_ms,
        MEMBERSHIP_LOOKUP_TIMEOUT,
    )
    .await?
    .ok_or(IdentitySessionError::MembershipNotFound)?;

    // Directory I/O is asynchronous and may outlive the IdP assertion. Re-sample
    // trusted time before minting; never issue a session using the pre-I/O time.
    let issued_at_unix_ms = clock
        .now_unix_ms()
        .map_err(|_| IdentitySessionError::ClockUnavailable)?;
    if claims.issued_at_unix_ms > issued_at_unix_ms.saturating_add(MAX_CLOCK_SKEW_MS)
        || claims.expires_at_unix_ms <= issued_at_unix_ms
        || claims.expires_at_unix_ms <= claims.issued_at_unix_ms
        || claims
            .expires_at_unix_ms
            .saturating_sub(claims.issued_at_unix_ms)
            > MAX_IDENTITY_TTL_MS
    {
        return Err(IdentitySessionError::Identity(
            IdentityError::ExpiredOrExcessiveLifetime,
        ));
    }

    if resolved.idp_subject != claims.subject_id {
        return Err(IdentitySessionError::MembershipMismatch);
    }
    if !bounded_database_identifier(&resolved.tenant_id)
        || !bounded_database_identifier(&resolved.subject_id)
        || !bounded_idp_subject(&resolved.idp_subject)
    {
        return Err(IdentitySessionError::InvalidMembership);
    }

    let nonce = nonce_source
        .next_nonce()
        .map_err(|_| IdentitySessionError::NonceUnavailable)?;
    if nonce.iter().all(|byte| *byte == 0) {
        return Err(IdentitySessionError::InvalidNonce);
    }
    let role = match resolved.role {
        OperatorRole::Viewer => {
            ujani_enterprise_policy::operator_control_plane::OperatorRole::Viewer
        }
        OperatorRole::Operator => {
            ujani_enterprise_policy::operator_control_plane::OperatorRole::Operator
        }
        OperatorRole::Administrator => {
            ujani_enterprise_policy::operator_control_plane::OperatorRole::Administrator
        }
    };
    let session_claims = ujani_enterprise_policy::operator_control_plane::OperatorSessionClaims {
        subject_id: resolved.subject_id,
        tenant_id: resolved.tenant_id,
        role,
        issued_at_unix_ms,
        expires_at_unix_ms: claims
            .expires_at_unix_ms
            .min(issued_at_unix_ms.saturating_add(
                ujani_enterprise_policy::operator_control_plane::OPERATOR_SESSION_MAX_TTL_MS,
            )),
        nonce,
    };
    session_signer
        .mint_after_identity_verification(&session_claims, issued_at_unix_ms)
        .map_err(|_| IdentitySessionError::SessionSigningUnavailable)
}

/// User-principal operations only. Marking a checkpoint anchored is deliberately
/// excluded: that transition must be performed by a separate internal service
/// after cryptographic verification of the external provider receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TenantOperation {
    ReadOperatorOverview,
    ReadConsentCheckpoint,
    AppendPendingConsentCheckpoint,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantTransactionResult {
    pub tenant_id: String,
    pub committed: bool,
}

/// Service-owned transaction port. Implementations derive the tenant only from
/// VerifiedPrincipal, begin a bounded transaction, set role/tenant context
/// transaction-locally, execute one allow-listed operation, and commit or roll
/// back. Dropping the future must cancel pending I/O and roll back uncommitted
/// work. Never accept raw SQL, a caller-supplied tenant, or an arbitrary closure.
pub trait TenantTransactionPort: Send + Sync {
    fn execute<'a>(
        &'a self,
        principal: &'a VerifiedPrincipal,
        operation: TenantOperation,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<TenantTransactionResult, TenantTransactionError>>
                + Send
                + 'a,
        >,
    >;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TenantTransactionError {
    Forbidden,
    Unavailable,
    RolledBack,
    TenantBindingMismatch,
    CommitNotConfirmed,
}

/// Enforce least-privilege role policy before opening a tenant transaction.
fn authorize_tenant_operation(
    principal: &VerifiedPrincipal,
    operation: TenantOperation,
) -> Result<(), TenantTransactionError> {
    let allowed = match operation {
        TenantOperation::ReadOperatorOverview | TenantOperation::ReadConsentCheckpoint => true,
        TenantOperation::AppendPendingConsentCheckpoint => {
            matches!(
                principal.role,
                OperatorRole::Operator | OperatorRole::Administrator
            )
        }
    };
    if allowed {
        Ok(())
    } else {
        Err(TenantTransactionError::Forbidden)
    }
}

/// Enforce the postcondition at the service boundary as defense in depth.
pub async fn execute_tenant_operation<T: TenantTransactionPort>(
    transactions: &T,
    principal: &VerifiedPrincipal,
    operation: TenantOperation,
    now_unix_ms: u64,
) -> Result<TenantTransactionResult, TenantTransactionError> {
    if now_unix_ms >= principal.expires_at_unix_ms {
        return Err(TenantTransactionError::Forbidden);
    }
    authorize_tenant_operation(principal, operation)?;
    let result = transactions.execute(principal, operation).await?;
    if result.tenant_id != principal.tenant_id {
        return Err(TenantTransactionError::TenantBindingMismatch);
    }
    if !result.committed {
        return Err(TenantTransactionError::CommitNotConfirmed);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{ready, Future};
    use std::pin::Pin;
    use ujani_enterprise_policy::operator_control_plane::{
        OperatorSessionKeyRing, OperatorSessionProviderVerifier,
    };

    fn test_session_signer() -> OperatorSessionProviderVerifier<OperatorSessionKeyRing> {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("OS CSPRNG should be available in tests");
        OperatorSessionProviderVerifier::new(
            OperatorSessionKeyRing::new("test-session-key", vec![("test-session-key".into(), key)])
                .expect("random test key should be valid"),
        )
    }

    const NOW: u64 = 1_000_000;

    struct FixedClock(u64);
    impl IdentityClock for FixedClock {
        fn now_unix_ms(&self) -> Result<u64, IdentityClockError> {
            Ok(self.0)
        }
    }

    struct NeverCalledVerifier;

    impl IdentityAssertionVerifier for NeverCalledVerifier {
        fn verify(
            &self,
            _assertion: &[u8],
            _now_unix_ms: u64,
        ) -> Result<VerifiedIdentityClaims, IdentityError> {
            panic!("oversized assertions must be rejected before invoking the identity adapter");
        }
    }

    struct FakeVerifier {
        claims: Result<VerifiedIdentityClaims, IdentityError>,
    }

    impl IdentityAssertionVerifier for FakeVerifier {
        fn verify(
            &self,
            assertion: &[u8],
            _now_unix_ms: u64,
        ) -> Result<VerifiedIdentityClaims, IdentityError> {
            if assertion != b"verified-test-assertion" {
                return Err(IdentityError::InvalidAssertion);
            }
            self.claims.clone()
        }
    }

    fn claims() -> VerifiedIdentityClaims {
        VerifiedIdentityClaims {
            issuer: "https://idp.example.test".into(),
            audience: "ujani-enterprise".into(),
            subject_id: "subject-01".into(),
            tenant_id: "tenant-a".into(),
            role: OperatorRole::Operator,
            issued_at_unix_ms: NOW - 100,
            expires_at_unix_ms: NOW + 60_000,
            tenant_membership_verified: true,
            account_active: true,
            required_authentication_satisfied: true,
        }
    }

    fn principal_with_role(role: OperatorRole) -> VerifiedPrincipal {
        let mut verified_claims = claims();
        verified_claims.role = role;
        authenticate_identity(
            &FakeVerifier {
                claims: Ok(verified_claims),
            },
            &IdentityPolicy {
                issuer: "https://idp.example.test".into(),
                audience: "ujani-enterprise".into(),
            },
            b"verified-test-assertion",
            NOW,
        )
        .unwrap()
    }

    fn principal() -> VerifiedPrincipal {
        principal_with_role(OperatorRole::Operator)
    }

    struct FakeTransactions {
        tenant_id: String,
        committed: bool,
    }

    impl TenantTransactionPort for FakeTransactions {
        fn execute<'a>(
            &'a self,
            _principal: &'a VerifiedPrincipal,
            _operation: TenantOperation,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<TenantTransactionResult, TenantTransactionError>>
                    + Send
                    + 'a,
            >,
        > {
            Box::pin(ready(Ok(TenantTransactionResult {
                tenant_id: self.tenant_id.clone(),
                committed: self.committed,
            })))
        }
    }

    #[test]
    fn customer_identity_policy_requires_an_exact_https_issuer() {
        assert!(valid_https_issuer("https://idp.example.test"));
        assert!(valid_https_issuer("https://idp.example.test/tenant/realm"));
        for invalid in [
            "http://idp.example.test",
            "https://",
            "https://user@idp.example.test",
            "https://idp.example.test?tenant=other",
            "https://idp.example.test#fragment",
            "https://idp.example.test\n",
            "https://bad host.example.test",
            "https://-bad.example.test",
            "https://bad-.example.test",
            "https://bad..example.test",
            "https://example.test:",
            "https://example.test:65536",
            "https://example.test:0",
            "https://example.test:443:444",
            "https://[not-ipv6]/issuer",
            "https://999.999.999.999",
        ] {
            assert!(
                !valid_https_issuer(invalid),
                "accepted unsafe issuer: {invalid:?}"
            );
        }
        assert!(!valid_identity_policy(&IdentityPolicy {
            issuer: "https://idp.example.test".into(),
            audience: "audience\nwith-newline".into(),
        }));
        assert!(!valid_identity_policy(&IdentityPolicy {
            issuer: "https://idp.example.test".into(),
            audience: "   \t  ".into(),
        }));
        assert!(!valid_identity_policy(&IdentityPolicy {
            issuer: "https://idp.example.test".into(),
            audience: "\u{00a0}\u{2003}".into(),
        }));
    }

    #[tokio::test]
    async fn insecure_issuer_is_rejected_before_identity_adapter_or_membership_lookup() {
        let insecure_policy = IdentityPolicy {
            issuer: "http://idp.example.test".into(),
            audience: "ujani-enterprise".into(),
        };
        assert_eq!(
            authenticate_identity(
                &NeverCalledVerifier,
                &insecure_policy,
                b"verified-test-assertion",
                NOW,
            ),
            Err(IdentityError::IssuerOrAudienceMismatch)
        );
        assert_eq!(
            issue_operator_session(
                &NeverCalledVerifier,
                &FakeMembership(Ok(None)),
                &FixedNonce([9; 16]),
                &test_session_signer(),
                &insecure_policy,
                b"verified-test-assertion",
                &AtomicIdentityClock(std::sync::Arc::new(std::sync::atomic::AtomicU64::new(NOW),)),
            )
            .await,
            Err(IdentitySessionError::Identity(
                IdentityError::IssuerOrAudienceMismatch,
            ))
        );
    }

    #[test]
    fn oversized_assertion_is_rejected_before_identity_adapter() {
        let policy = IdentityPolicy {
            issuer: "https://idp.example.test".into(),
            audience: "ujani-enterprise".into(),
        };
        let oversized = vec![b'x'; 16 * 1024 + 1];
        assert_eq!(
            authenticate_identity(&NeverCalledVerifier, &policy, &oversized, NOW),
            Err(IdentityError::InvalidAssertion)
        );
    }

    #[test]
    fn only_verifier_minted_claims_can_create_principal() {
        let verifier = FakeVerifier {
            claims: Ok(claims()),
        };
        let p = authenticate_identity(
            &verifier,
            &IdentityPolicy {
                issuer: "https://idp.example.test".into(),
                audience: "ujani-enterprise".into(),
            },
            b"verified-test-assertion",
            NOW,
        )
        .unwrap();
        assert_eq!(p.tenant_id(), "tenant-a");
        assert_eq!(p.role(), OperatorRole::Operator);
        assert_eq!(
            authenticate_identity(
                &verifier,
                &IdentityPolicy {
                    issuer: "https://idp.example.test".into(),
                    audience: "ujani-enterprise".into(),
                },
                br#"{"tenant_id":"tenant-b","role":"administrator"}"#,
                NOW,
            ),
            Err(IdentityError::InvalidAssertion)
        );
    }

    #[test]
    fn empty_or_oversized_identity_policy_is_rejected() {
        let verifier = FakeVerifier {
            claims: Ok(claims()),
        };
        let empty_policy = IdentityPolicy {
            issuer: String::new(),
            audience: "ujani-enterprise".into(),
        };
        assert_eq!(
            authenticate_identity(&verifier, &empty_policy, b"verified-test-assertion", NOW,),
            Err(IdentityError::IssuerOrAudienceMismatch)
        );
        let oversized_policy = IdentityPolicy {
            issuer: "i".repeat(2_049),
            audience: "ujani-enterprise".into(),
        };
        assert_eq!(
            authenticate_identity(
                &verifier,
                &oversized_policy,
                b"verified-test-assertion",
                NOW,
            ),
            Err(IdentityError::IssuerOrAudienceMismatch)
        );

        let mut oversized_claims = claims();
        oversized_claims.audience = "a".repeat(2_049);
        assert_eq!(
            authenticate_identity(
                &FakeVerifier {
                    claims: Ok(oversized_claims),
                },
                &IdentityPolicy {
                    issuer: "https://idp.example.test".into(),
                    audience: "ujani-enterprise".into(),
                },
                b"verified-test-assertion",
                NOW,
            ),
            Err(IdentityError::IssuerOrAudienceMismatch)
        );
    }

    #[test]
    fn issuer_audience_membership_account_and_authentication_are_required() {
        let policy = IdentityPolicy {
            issuer: "https://idp.example.test".into(),
            audience: "ujani-enterprise".into(),
        };
        let mut c = claims();
        c.issuer = "https://attacker.invalid".into();
        assert_eq!(
            authenticate_identity(
                &FakeVerifier { claims: Ok(c) },
                &policy,
                b"verified-test-assertion",
                NOW,
            ),
            Err(IdentityError::IssuerOrAudienceMismatch)
        );
        let mut c = claims();
        c.tenant_membership_verified = false;
        assert_eq!(
            authenticate_identity(
                &FakeVerifier { claims: Ok(c) },
                &policy,
                b"verified-test-assertion",
                NOW,
            ),
            Err(IdentityError::MembershipNotVerified)
        );
        let mut c = claims();
        c.account_active = false;
        assert_eq!(
            authenticate_identity(
                &FakeVerifier { claims: Ok(c) },
                &policy,
                b"verified-test-assertion",
                NOW,
            ),
            Err(IdentityError::AccountInactive)
        );
        let mut c = claims();
        c.required_authentication_satisfied = false;
        assert_eq!(
            authenticate_identity(
                &FakeVerifier { claims: Ok(c) },
                &policy,
                b"verified-test-assertion",
                NOW,
            ),
            Err(IdentityError::AuthenticationPolicyNotSatisfied)
        );
    }

    #[test]
    fn identity_lifetime_is_bounded_and_expiry_is_rejected() {
        let policy = IdentityPolicy {
            issuer: "https://idp.example.test".into(),
            audience: "ujani-enterprise".into(),
        };
        let mut c = claims();
        c.expires_at_unix_ms = c.issued_at_unix_ms + MAX_IDENTITY_TTL_MS + 1;
        assert_eq!(
            authenticate_identity(
                &FakeVerifier { claims: Ok(c) },
                &policy,
                b"verified-test-assertion",
                NOW,
            ),
            Err(IdentityError::ExpiredOrExcessiveLifetime)
        );
        let mut c = claims();
        c.expires_at_unix_ms = NOW;
        assert_eq!(
            authenticate_identity(
                &FakeVerifier { claims: Ok(c) },
                &policy,
                b"verified-test-assertion",
                NOW,
            ),
            Err(IdentityError::ExpiredOrExcessiveLifetime)
        );
    }

    #[tokio::test]
    async fn tenant_operations_enforce_least_privilege_before_transaction() {
        let viewer = principal_with_role(OperatorRole::Viewer);
        let operator = principal_with_role(OperatorRole::Operator);
        let administrator = principal_with_role(OperatorRole::Administrator);
        let transactions = FakeTransactions {
            tenant_id: "tenant-a".into(),
            committed: true,
        };

        assert_eq!(
            execute_tenant_operation(
                &transactions,
                &viewer,
                TenantOperation::AppendPendingConsentCheckpoint,
                NOW,
            )
            .await,
            Err(TenantTransactionError::Forbidden)
        );
        // External-anchor completion is not a user-principal operation at all.
        assert!(execute_tenant_operation(
            &transactions,
            &operator,
            TenantOperation::AppendPendingConsentCheckpoint,
            NOW,
        )
        .await
        .is_ok());
        assert!(execute_tenant_operation(
            &transactions,
            &administrator,
            TenantOperation::ReadConsentCheckpoint,
            NOW,
        )
        .await
        .is_ok());
    }

    #[tokio::test]
    async fn transaction_tenant_mismatch_and_unconfirmed_commit_fail_closed() {
        let p = principal();
        let wrong_tenant = FakeTransactions {
            tenant_id: "tenant-b".into(),
            committed: true,
        };
        assert_eq!(
            execute_tenant_operation(
                &wrong_tenant,
                &p,
                TenantOperation::ReadOperatorOverview,
                NOW
            )
            .await,
            Err(TenantTransactionError::TenantBindingMismatch)
        );
        let not_committed = FakeTransactions {
            tenant_id: "tenant-a".into(),
            committed: false,
        };
        assert_eq!(
            execute_tenant_operation(
                &not_committed,
                &p,
                TenantOperation::AppendPendingConsentCheckpoint,
                NOW
            )
            .await,
            Err(TenantTransactionError::CommitNotConfirmed)
        );
        let expired = execute_tenant_operation(
            &FakeTransactions {
                tenant_id: "tenant-a".into(),
                committed: true,
            },
            &p,
            TenantOperation::ReadOperatorOverview,
            p.expires_at_unix_ms(),
        )
        .await;
        assert_eq!(expired, Err(TenantTransactionError::Forbidden));
    }

    struct FakeMembership(Result<Option<ActiveOperatorMembership>, MembershipRepositoryError>);
    impl OperatorMembershipRepository for FakeMembership {
        fn find_active_membership<'a>(
            &'a self,
            issuer: &'a str,
            _idp_subject: &'a str,
            _now_unix_ms: u64,
        ) -> Pin<
            Box<
                dyn Future<
                        Output = Result<
                            Option<ActiveOperatorMembership>,
                            MembershipRepositoryError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                if issuer != "https://idp.example.test" {
                    return Ok(None);
                }
                self.0.clone()
            })
        }
    }

    struct FixedNonce([u8; 16]);
    impl SessionNonceSource for FixedNonce {
        fn next_nonce(&self) -> Result<[u8; 16], SessionNonceError> {
            Ok(self.0)
        }
    }

    #[test]
    fn os_nonce_source_uses_nonzero_operating_system_randomness() {
        let first = OsSessionNonceSource.next_nonce().unwrap();
        let second = OsSessionNonceSource.next_nonce().unwrap();
        assert!(first.iter().any(|byte| *byte != 0));
        assert!(second.iter().any(|byte| *byte != 0));
        assert_ne!(first, second);
    }

    struct AdvancingMembership {
        now: std::sync::Arc<std::sync::atomic::AtomicU64>,
        membership: ActiveOperatorMembership,
    }

    impl OperatorMembershipRepository for AdvancingMembership {
        fn find_active_membership<'a>(
            &'a self,
            issuer: &'a str,
            idp_subject: &'a str,
            _now_unix_ms: u64,
        ) -> Pin<
            Box<
                dyn Future<
                        Output = Result<
                            Option<ActiveOperatorMembership>,
                            MembershipRepositoryError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            let now = self.now.clone();
            let membership = self.membership.clone();
            let issuer = issuer.to_owned();
            let idp_subject = idp_subject.to_owned();
            Box::pin(async move {
                tokio::task::yield_now().await;
                now.store(NOW + 60_000, std::sync::atomic::Ordering::SeqCst);
                if issuer != "https://idp.example.test" || membership.idp_subject != idp_subject {
                    return Ok(None);
                }
                Ok(Some(membership))
            })
        }
    }

    #[tokio::test]
    async fn expired_assertion_after_async_membership_lookup_never_mints_session() {
        let now = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(NOW));
        let clock = AtomicIdentityClock(now.clone());
        let directory = AdvancingMembership {
            now,
            membership: ActiveOperatorMembership {
                tenant_id: "tenant-from-directory".into(),
                subject_id: "operator-01".into(),
                idp_subject: "subject-01".into(),
                role: OperatorRole::Administrator,
            },
        };
        let signer = test_session_signer();
        let result = issue_operator_session(
            &FakeVerifier {
                claims: Ok(claims()),
            },
            &directory,
            &FixedNonce([9; 16]),
            &signer,
            &IdentityPolicy {
                issuer: "https://idp.example.test".into(),
                audience: "ujani-enterprise".into(),
            },
            b"verified-test-assertion",
            &clock,
        )
        .await;
        assert_eq!(
            result,
            Err(IdentitySessionError::Identity(
                IdentityError::ExpiredOrExcessiveLifetime
            ))
        );
    }

    struct AtomicIdentityClock(std::sync::Arc<std::sync::atomic::AtomicU64>);
    impl IdentityClock for AtomicIdentityClock {
        fn now_unix_ms(&self) -> Result<u64, IdentityClockError> {
            Ok(self.0.load(std::sync::atomic::Ordering::SeqCst))
        }
    }

    struct FailSecondClock(std::sync::atomic::AtomicUsize);
    impl IdentityClock for FailSecondClock {
        fn now_unix_ms(&self) -> Result<u64, IdentityClockError> {
            if self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                Ok(NOW)
            } else {
                Err(IdentityClockError::Unavailable)
            }
        }
    }

    #[tokio::test]
    async fn clock_failure_after_membership_lookup_fails_closed_without_session() {
        let directory = FakeMembership(Ok(Some(ActiveOperatorMembership {
            tenant_id: "tenant-from-directory".into(),
            subject_id: "operator-01".into(),
            idp_subject: "subject-01".into(),
            role: OperatorRole::Administrator,
        })));
        let signer = test_session_signer();
        let clock = FailSecondClock(std::sync::atomic::AtomicUsize::new(0));
        let result = issue_operator_session(
            &FakeVerifier {
                claims: Ok(claims()),
            },
            &directory,
            &FixedNonce([9; 16]),
            &signer,
            &IdentityPolicy {
                issuer: "https://idp.example.test".into(),
                audience: "ujani-enterprise".into(),
            },
            b"verified-test-assertion",
            &clock,
        )
        .await;
        assert_eq!(result, Err(IdentitySessionError::ClockUnavailable));
    }

    #[tokio::test]
    async fn session_issuance_uses_persisted_membership_and_protected_signer() {
        use ujani_enterprise_policy::operator_control_plane::OperatorSessionVerifier;
        let policy = IdentityPolicy {
            issuer: "https://idp.example.test".into(),
            audience: "ujani-enterprise".into(),
        };
        let idp = FakeVerifier {
            claims: Ok(claims()),
        };
        let directory = FakeMembership(Ok(Some(ActiveOperatorMembership {
            tenant_id: "tenant-from-directory".into(),
            subject_id: "operator-01".into(),
            idp_subject: "subject-01".into(),
            role: OperatorRole::Administrator,
        })));
        let signer = test_session_signer();
        let token = issue_operator_session(
            &idp,
            &directory,
            &FixedNonce([9; 16]),
            &signer,
            &policy,
            b"verified-test-assertion",
            &FixedClock(NOW),
        )
        .await
        .unwrap();
        let verified = signer.verify_session(&token, NOW).unwrap();
        assert_eq!(
            verified.tenant_id, "tenant-from-directory",
            "tenant must come from the authoritative directory, not the IdP claim"
        );
        assert_eq!(verified.subject_id, "operator-01");
        assert_eq!(
            verified.role,
            ujani_enterprise_policy::operator_control_plane::OperatorRole::Administrator
        );
        assert_eq!(verified.nonce, [9; 16]);
    }

    #[tokio::test]
    async fn session_issuance_preserves_long_email_subject_and_caps_session_lifetime() {
        use ujani_enterprise_policy::operator_control_plane::OperatorSessionVerifier;
        let policy = IdentityPolicy {
            issuer: "https://idp.example.test".into(),
            audience: "ujani-enterprise".into(),
        };
        let mut identity = claims();
        identity.subject_id = format!("{}@example.com", "a".repeat(150));
        identity.tenant_id = "untrusted-idp-tenant-hint".into();
        identity.role = OperatorRole::Viewer;
        identity.issued_at_unix_ms = NOW + MAX_CLOCK_SKEW_MS;
        identity.expires_at_unix_ms = identity.issued_at_unix_ms + MAX_IDENTITY_TTL_MS;
        let subject = identity.subject_id.clone();
        let directory_tenant = format!("tenant-{}", "x".repeat(100));
        let directory = FakeMembership(Ok(Some(ActiveOperatorMembership {
            tenant_id: directory_tenant.clone(),
            subject_id: "operator-long-subject".into(),
            idp_subject: subject.clone(),
            role: OperatorRole::Administrator,
        })));
        let signer = test_session_signer();
        let token = issue_operator_session(
            &FakeVerifier {
                claims: Ok(identity),
            },
            &directory,
            &FixedNonce([9; 16]),
            &signer,
            &policy,
            b"verified-test-assertion",
            &FixedClock(NOW),
        )
        .await
        .unwrap();
        let verified = signer.verify_session(&token, NOW).unwrap();
        assert_eq!(verified.subject_id, "operator-long-subject");
        assert_eq!(verified.tenant_id, directory_tenant);
        assert_eq!(
            verified.expires_at_unix_ms,
            NOW + ujani_enterprise_policy::operator_control_plane::OPERATOR_SESSION_MAX_TTL_MS
        );
        assert_eq!(
            verified.role,
            ujani_enterprise_policy::operator_control_plane::OperatorRole::Administrator
        );
    }

    #[tokio::test]
    async fn session_issuance_rejects_ambiguous_or_mismatched_directory_membership() {
        let policy = IdentityPolicy {
            issuer: "https://idp.example.test".into(),
            audience: "ujani-enterprise".into(),
        };
        let idp = FakeVerifier {
            claims: Ok(claims()),
        };
        let signer = test_session_signer();

        assert_eq!(
            issue_operator_session(
                &idp,
                &FakeMembership(Err(MembershipRepositoryError::AmbiguousMembership)),
                &FixedNonce([9; 16]),
                &signer,
                &policy,
                b"verified-test-assertion",
                &FixedClock(NOW),
            )
            .await,
            Err(IdentitySessionError::MembershipMismatch)
        );
        assert_eq!(
            issue_operator_session(
                &idp,
                &FakeMembership(Ok(Some(ActiveOperatorMembership {
                    tenant_id: "tenant-a".into(),
                    subject_id: "operator-01".into(),
                    idp_subject: "different-subject".into(),
                    role: OperatorRole::Operator,
                }))),
                &FixedNonce([9; 16]),
                &signer,
                &policy,
                b"verified-test-assertion",
                &FixedClock(NOW),
            )
            .await,
            Err(IdentitySessionError::MembershipMismatch)
        );
    }

    struct CountingNonce(std::sync::atomic::AtomicUsize);

    impl SessionNonceSource for CountingNonce {
        fn next_nonce(&self) -> Result<[u8; 16], SessionNonceError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok([9; 16])
        }
    }

    #[tokio::test]
    async fn ambiguous_membership_is_rejected_before_session_nonce_or_signing() {
        let policy = IdentityPolicy {
            issuer: "https://idp.example.test".into(),
            audience: "ujani-enterprise".into(),
        };
        let nonce = CountingNonce(std::sync::atomic::AtomicUsize::new(0));
        let signer = test_session_signer();

        let result = issue_operator_session(
            &FakeVerifier {
                claims: Ok(claims()),
            },
            &FakeMembership(Err(MembershipRepositoryError::AmbiguousMembership)),
            &nonce,
            &signer,
            &policy,
            b"verified-test-assertion",
            &FixedClock(NOW),
        )
        .await;

        assert_eq!(result, Err(IdentitySessionError::MembershipMismatch));
        assert_eq!(
            nonce.0.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "ambiguous tenant membership must be rejected before allocating a session nonce"
        );
    }

    struct PendingMembership {
        dropped: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    struct PendingLookupGuard(std::sync::Arc<std::sync::atomic::AtomicBool>);

    impl Drop for PendingLookupGuard {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl OperatorMembershipRepository for PendingMembership {
        fn find_active_membership<'a>(
            &'a self,
            _issuer: &'a str,
            _idp_subject: &'a str,
            _now_unix_ms: u64,
        ) -> Pin<
            Box<
                dyn Future<
                        Output = Result<
                            Option<ActiveOperatorMembership>,
                            MembershipRepositoryError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            let guard = PendingLookupGuard(self.dropped.clone());
            Box::pin(async move {
                let _guard = guard;
                std::future::pending().await
            })
        }
    }

    #[tokio::test]
    async fn membership_lookup_timeout_fails_closed_and_drops_pending_io() {
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let repository = PendingMembership {
            dropped: dropped.clone(),
        };
        let result = find_active_membership_with_timeout(
            &repository,
            "https://idp.example.test",
            "subject-01",
            NOW,
            Duration::from_millis(1),
        )
        .await;
        assert_eq!(result, Err(IdentitySessionError::MembershipLookupTimedOut));
        assert!(
            dropped.load(std::sync::atomic::Ordering::SeqCst),
            "timed-out membership future must be dropped to release its I/O resources"
        );
    }

    #[tokio::test]
    async fn session_issuance_fails_closed_on_membership_or_nonce_failure() {
        let policy = IdentityPolicy {
            issuer: "https://idp.example.test".into(),
            audience: "ujani-enterprise".into(),
        };
        let idp = FakeVerifier {
            claims: Ok(claims()),
        };
        let signer = test_session_signer();
        assert_eq!(
            issue_operator_session(
                &idp,
                &FakeMembership(Err(MembershipRepositoryError::Unavailable)),
                &FixedNonce([9; 16]),
                &signer,
                &policy,
                b"verified-test-assertion",
                &FixedClock(NOW),
            )
            .await,
            Err(IdentitySessionError::MembershipUnavailable)
        );
        assert_eq!(
            issue_operator_session(
                &idp,
                &FakeMembership(Ok(None)),
                &FixedNonce([9; 16]),
                &signer,
                &policy,
                b"verified-test-assertion",
                &FixedClock(NOW),
            )
            .await,
            Err(IdentitySessionError::MembershipNotFound)
        );
        assert_eq!(
            issue_operator_session(
                &idp,
                &FakeMembership(Ok(Some(ActiveOperatorMembership {
                    tenant_id: "tenant-a".into(),
                    subject_id: "subject-01".into(),
                    idp_subject: "subject-01".into(),
                    role: OperatorRole::Operator,
                }))),
                &FixedNonce([0; 16]),
                &signer,
                &policy,
                b"verified-test-assertion",
                &FixedClock(NOW),
            )
            .await,
            Err(IdentitySessionError::InvalidNonce)
        );
    }
}
