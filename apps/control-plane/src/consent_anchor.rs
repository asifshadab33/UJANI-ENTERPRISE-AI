//! Transport-independent contract for a separately administered monotonic consent-audit anchor.
//!
//! This module defines a boundary only. It deliberately contains no network client,
//! database implementation, signing key, or production provider. A provider must
//! implement atomic compare-and-append and independently verifiable receipts.
//! The in-memory fake below is test-only and must never be configured as production
//! authority.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

pub const CHECKPOINT_SCHEMA_VERSION: u16 = 1;
pub const MAX_TENANT_ID_BYTES: usize = 128;
pub const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;
pub const MAX_PROVIDER_KEY_ID_BYTES: usize = 128;
/// Maximum time the control plane waits for a customer-operated anti-rollback provider.
/// A timeout is fail-closed: no local consent transition is authorised by it.
pub const ANCHOR_PROVIDER_TIMEOUT: Duration = Duration::from_secs(5);

/// Position of the currently accepted checkpoint in one tenant namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorPosition {
    pub sequence: u64,
    pub digest: [u8; 32],
}

/// Canonical checkpoint input. The digest is computed by the trusted host from
/// the versioned canonical audit-chain representation; it is not supplied by a
/// browser or other untrusted caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentAuditCheckpoint {
    pub schema_version: u16,
    pub tenant_id: String,
    pub sequence: u64,
    pub previous_digest: Option<[u8; 32]>,
    pub chain_head_digest: [u8; 32],
    pub idempotency_key: String,
}

impl ConsentAuditCheckpoint {
    pub fn validate(&self) -> Result<(), AnchorError> {
        if self.schema_version != CHECKPOINT_SCHEMA_VERSION
            || self.tenant_id.is_empty()
            || self.tenant_id.len() > MAX_TENANT_ID_BYTES
            || !self
                .tenant_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            || self.sequence == 0
            || self.idempotency_key.is_empty()
            || self.idempotency_key.len() > MAX_IDEMPOTENCY_KEY_BYTES
            || !self
                .idempotency_key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return Err(AnchorError::InvalidCheckpoint);
        }
        Ok(())
    }
}

/// Provider receipt. A production verifier must authenticate its signature and
/// trust chain; matching these fields alone is not cryptographic verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorReceipt {
    pub tenant_id: String,
    pub position: AnchorPosition,
    pub provider_key_id: String,
    pub trusted_time_unix_ms: u64,
    pub signature: Vec<u8>,
}

/// Fail-closed errors. Provider outages and ambiguous outcomes must not be
/// converted into a successful authority transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorError {
    InvalidCheckpoint,
    StalePredecessor,
    ConflictingIdempotencyKey,
    ForkOrSequenceConflict,
    Unavailable,
    InvalidReceipt,
    ReceiptVerificationFailed,
}

/// Atomic, tenant-scoped compare-and-append port.
///
/// Implementations must provide linearizable conditional append in a trust
/// domain independently administered from the application database. Exact
/// retries with the same tenant/idempotency key and identical checkpoint must
/// return the original receipt. A reused key with different content, stale
/// predecessor, sequence gap, or same-sequence fork must be rejected.
pub trait ConsentAuditAnchor: Send + Sync {
    fn compare_and_append<'a>(
        &'a self,
        expected_previous: Option<AnchorPosition>,
        checkpoint: ConsentAuditCheckpoint,
    ) -> Pin<Box<dyn Future<Output = Result<AnchorReceipt, AnchorError>> + Send + 'a>>;

    fn read_current<'a>(
        &'a self,
        tenant_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<AnchorReceipt>, AnchorError>> + Send + 'a>>;
}

/// Cryptographic verification is intentionally a separate dependency from the
/// transport port. Production must pin trusted provider keys and support
/// historical key verification after rotation.
pub trait AnchorReceiptVerifier: Send + Sync {
    fn verify(&self, receipt: &AnchorReceipt) -> Result<(), AnchorError>;
}

/// Opaque proof that an external anchor receipt passed both structural
/// binding checks and the configured cryptographic verifier. Its fields are
/// private so downstream state transitions cannot accept an unverified receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAnchorReceipt {
    receipt: AnchorReceipt,
}

impl VerifiedAnchorReceipt {
    pub fn receipt(&self) -> &AnchorReceipt {
        &self.receipt
    }
}

async fn await_anchor_provider<T>(
    operation: impl Future<Output = Result<T, AnchorError>>,
    timeout: Duration,
) -> Result<T, AnchorError> {
    tokio::time::timeout(timeout, operation)
        .await
        .map_err(|_| AnchorError::Unavailable)?
}

/// Append a checkpoint and return trusted evidence only after cryptographic
/// receipt verification. Provider I/O is bounded; timing out drops the in-flight
/// future so cancellation-aware adapters can release sockets and DB resources.
/// A provider may have committed before a timeout, so retries MUST use the same
/// tenant/idempotency key and identical checkpoint to obtain the original receipt.
pub async fn append_and_verify_anchor<A, V>(
    anchor: &A,
    verifier: &V,
    expected_previous: Option<AnchorPosition>,
    checkpoint: ConsentAuditCheckpoint,
) -> Result<VerifiedAnchorReceipt, AnchorError>
where
    A: ConsentAuditAnchor,
    V: AnchorReceiptVerifier,
{
    checkpoint.validate()?;
    let receipt = await_anchor_provider(
        anchor.compare_and_append(expected_previous, checkpoint.clone()),
        ANCHOR_PROVIDER_TIMEOUT,
    )
    .await?;
    validate_anchor_receipt(&checkpoint, &receipt)?;
    verifier.verify(&receipt)?;
    Ok(VerifiedAnchorReceipt { receipt })
}

/// Read and cryptographically verify the current external checkpoint for a tenant.
///
/// This read path is bounded just like compare-and-append. A missing checkpoint
/// is a valid empty namespace; provider errors, malformed receipts and failed
/// signature verification fail closed. The tenant is supplied by trusted host
/// context, never by an HTTP request body.
pub async fn read_and_verify_current_anchor<A, V>(
    anchor: &A,
    verifier: &V,
    tenant_id: &str,
) -> Result<Option<VerifiedAnchorReceipt>, AnchorError>
where
    A: ConsentAuditAnchor,
    V: AnchorReceiptVerifier,
{
    read_and_verify_current_anchor_with_timeout(
        anchor,
        verifier,
        tenant_id,
        ANCHOR_PROVIDER_TIMEOUT,
    )
    .await
}

async fn read_and_verify_current_anchor_with_timeout<A, V>(
    anchor: &A,
    verifier: &V,
    tenant_id: &str,
    timeout: Duration,
) -> Result<Option<VerifiedAnchorReceipt>, AnchorError>
where
    A: ConsentAuditAnchor,
    V: AnchorReceiptVerifier,
{
    if tenant_id.is_empty()
        || tenant_id.len() > MAX_TENANT_ID_BYTES
        || !tenant_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(AnchorError::InvalidCheckpoint);
    }

    let receipt = await_anchor_provider(anchor.read_current(tenant_id), timeout).await?;

    let Some(receipt) = receipt else {
        return Ok(None);
    };

    if receipt.tenant_id != tenant_id
        || receipt.position.sequence == 0
        || receipt.provider_key_id.is_empty()
        || receipt.provider_key_id.len() > MAX_PROVIDER_KEY_ID_BYTES
        || receipt.trusted_time_unix_ms == 0
        || receipt.signature.is_empty()
        || receipt.signature.len() > 4096
    {
        return Err(AnchorError::InvalidReceipt);
    }

    verifier.verify(&receipt)?;
    Ok(Some(VerifiedAnchorReceipt { receipt }))
}

/// Reject a provider response unless it exactly acknowledges the requested
/// tenant, sequence and chain digest and carries bounded verification metadata.
/// Call the configured cryptographic verifier after this structural check.
pub fn validate_anchor_receipt(
    checkpoint: &ConsentAuditCheckpoint,
    receipt: &AnchorReceipt,
) -> Result<(), AnchorError> {
    checkpoint.validate()?;
    if receipt.tenant_id != checkpoint.tenant_id
        || receipt.position.sequence != checkpoint.sequence
        || receipt.position.digest != checkpoint.chain_head_digest
        || receipt.provider_key_id.is_empty()
        || receipt.provider_key_id.len() > MAX_PROVIDER_KEY_ID_BYTES
        || receipt.trusted_time_unix_ms == 0
        || receipt.signature.is_empty()
        || receipt.signature.len() > 4096
    {
        return Err(AnchorError::InvalidReceipt);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::future::{ready, Future};
    use std::pin::Pin;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeAnchor {
        tenants: Mutex<HashMap<String, AnchorReceipt>>,
        idempotency: Mutex<HashMap<(String, String), (ConsentAuditCheckpoint, AnchorReceipt)>>,
    }

    impl ConsentAuditAnchor for FakeAnchor {
        fn compare_and_append<'a>(
            &'a self,
            expected_previous: Option<AnchorPosition>,
            checkpoint: ConsentAuditCheckpoint,
        ) -> Pin<Box<dyn Future<Output = Result<AnchorReceipt, AnchorError>> + Send + 'a>> {
            let result = (|| {
                checkpoint.validate()?;
                let idem_key = (
                    checkpoint.tenant_id.clone(),
                    checkpoint.idempotency_key.clone(),
                );
                let mut idempotency = self
                    .idempotency
                    .lock()
                    .map_err(|_| AnchorError::Unavailable)?;
                if let Some((prior, receipt)) = idempotency.get(&idem_key) {
                    return if prior == &checkpoint {
                        Ok(receipt.clone())
                    } else {
                        Err(AnchorError::ConflictingIdempotencyKey)
                    };
                }

                let mut tenants = self.tenants.lock().map_err(|_| AnchorError::Unavailable)?;
                let current = tenants.get(&checkpoint.tenant_id);
                let actual_previous = current.map(|r| r.position.clone());
                if actual_previous != expected_previous {
                    return Err(AnchorError::StalePredecessor);
                }
                let expected_sequence = match actual_previous.as_ref() {
                    Some(position) => position
                        .sequence
                        .checked_add(1)
                        .ok_or(AnchorError::ForkOrSequenceConflict)?,
                    None => 1,
                };
                if checkpoint.sequence != expected_sequence {
                    return Err(AnchorError::ForkOrSequenceConflict);
                }
                if checkpoint.previous_digest != actual_previous.as_ref().map(|p| p.digest) {
                    return Err(AnchorError::StalePredecessor);
                }

                let receipt = AnchorReceipt {
                    tenant_id: checkpoint.tenant_id.clone(),
                    position: AnchorPosition {
                        sequence: checkpoint.sequence,
                        digest: checkpoint.chain_head_digest,
                    },
                    provider_key_id: "fake-test-key".into(),
                    trusted_time_unix_ms: 1,
                    signature: vec![0xA5],
                };
                tenants.insert(checkpoint.tenant_id.clone(), receipt.clone());
                idempotency.insert(idem_key, (checkpoint, receipt.clone()));
                Ok(receipt)
            })();
            Box::pin(ready(result))
        }

        fn read_current<'a>(
            &'a self,
            tenant_id: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Option<AnchorReceipt>, AnchorError>> + Send + 'a>>
        {
            let result = self
                .tenants
                .lock()
                .map_err(|_| AnchorError::Unavailable)
                .map(|tenants| tenants.get(tenant_id).cloned());
            Box::pin(ready(result))
        }
    }

    fn checkpoint(
        tenant: &str,
        sequence: u64,
        previous_digest: Option<[u8; 32]>,
        digest: [u8; 32],
        idempotency_key: &str,
    ) -> ConsentAuditCheckpoint {
        ConsentAuditCheckpoint {
            schema_version: CHECKPOINT_SCHEMA_VERSION,
            tenant_id: tenant.into(),
            sequence,
            previous_digest,
            chain_head_digest: digest,
            idempotency_key: idempotency_key.into(),
        }
    }

    fn run<F: Future>(future: F) -> F::Output {
        // All fake operations are immediately-ready futures. This tiny executor
        // avoids adding a runtime dependency to this contract-only test module.
        use std::task::{Context, Poll, Waker};
        let mut context = Context::from_waker(Waker::noop());
        let mut future = std::pin::pin!(future);
        match future.as_mut().poll(&mut context) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("fake anchor future unexpectedly pending"),
        }
    }

    #[tokio::test]
    async fn anchor_provider_timeout_cancels_inflight_operation_and_fails_closed() {
        use std::future::pending;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let guard = DropFlag(Arc::clone(&dropped));
        let operation = async move {
            let _guard = guard;
            pending::<()>().await;
            Ok::<(), AnchorError>(())
        };

        let result = await_anchor_provider(operation, Duration::from_millis(5)).await;
        assert_eq!(result, Err(AnchorError::Unavailable));
        assert!(
            dropped.load(Ordering::SeqCst),
            "timed-out provider future must be dropped"
        );
    }

    #[test]
    fn exact_retry_is_idempotent_and_returns_original_receipt() {
        let anchor = FakeAnchor::default();
        let first = checkpoint("tenant-a", 1, None, [1; 32], "request-1");
        let receipt = run(anchor.compare_and_append(None, first.clone())).unwrap();
        let retry = run(anchor.compare_and_append(None, first.clone())).unwrap();
        assert_eq!(receipt, retry);
        assert_eq!(run(anchor.read_current("tenant-a")).unwrap(), Some(receipt));
    }

    #[test]
    fn reused_idempotency_key_with_different_digest_is_rejected() {
        let anchor = FakeAnchor::default();
        let first = checkpoint("tenant-a", 1, None, [1; 32], "request-1");
        run(anchor.compare_and_append(None, first)).unwrap();
        let conflicting = checkpoint("tenant-a", 1, None, [2; 32], "request-1");
        assert_eq!(
            run(anchor.compare_and_append(None, conflicting)),
            Err(AnchorError::ConflictingIdempotencyKey)
        );
    }

    #[test]
    fn stale_predecessor_and_fork_are_rejected() {
        let anchor = FakeAnchor::default();
        let first = checkpoint("tenant-a", 1, None, [1; 32], "request-1");
        let first_receipt = run(anchor.compare_and_append(None, first)).unwrap();
        let stale = checkpoint("tenant-a", 2, Some([9; 32]), [2; 32], "request-2");
        assert_eq!(
            run(anchor.compare_and_append(Some(first_receipt.position.clone()), stale)),
            Err(AnchorError::StalePredecessor)
        );
        let skipped = checkpoint("tenant-a", 3, Some([1; 32]), [3; 32], "request-3");
        assert_eq!(
            run(anchor.compare_and_append(Some(first_receipt.position), skipped)),
            Err(AnchorError::ForkOrSequenceConflict)
        );
    }

    #[test]
    fn tenant_namespaces_are_independent() {
        let anchor = FakeAnchor::default();
        let a = checkpoint("tenant-a", 1, None, [1; 32], "request-1");
        let b = checkpoint("tenant-b", 1, None, [2; 32], "request-1");
        run(anchor.compare_and_append(None, a)).unwrap();
        run(anchor.compare_and_append(None, b)).unwrap();
        assert_eq!(
            run(anchor.read_current("tenant-a"))
                .unwrap()
                .unwrap()
                .position
                .digest,
            [1; 32]
        );
        assert_eq!(
            run(anchor.read_current("tenant-b"))
                .unwrap()
                .unwrap()
                .position
                .digest,
            [2; 32]
        );
    }

    #[test]
    fn sequence_exhaustion_is_rejected_without_reusing_terminal_sequence() {
        let anchor = FakeAnchor::default();
        let terminal = AnchorReceipt {
            tenant_id: "tenant-a".into(),
            position: AnchorPosition {
                sequence: u64::MAX,
                digest: [9; 32],
            },
            provider_key_id: "fake-test-key".into(),
            trusted_time_unix_ms: 1,
            signature: vec![0xA5],
        };
        anchor
            .tenants
            .lock()
            .unwrap()
            .insert("tenant-a".into(), terminal.clone());

        let next = checkpoint(
            "tenant-a",
            u64::MAX,
            Some(terminal.position.digest),
            [10; 32],
            "terminal-retry-with-new-key",
        );
        assert_eq!(
            run(anchor.compare_and_append(Some(terminal.position.clone()), next)),
            Err(AnchorError::ForkOrSequenceConflict)
        );
        assert_eq!(
            run(anchor.read_current("tenant-a")).unwrap(),
            Some(terminal)
        );
    }

    #[test]
    fn receipt_metadata_bounds_and_required_fields_are_enforced() {
        let request = checkpoint("tenant-a", 1, None, [7; 32], "request-1");
        let valid = AnchorReceipt {
            tenant_id: "tenant-a".into(),
            position: AnchorPosition {
                sequence: 1,
                digest: [7; 32],
            },
            provider_key_id: "provider-key".into(),
            trusted_time_unix_ms: 10,
            signature: vec![1; 64],
        };

        let mut wrong_sequence = valid.clone();
        wrong_sequence.position.sequence = 2;
        let mut wrong_digest = valid.clone();
        wrong_digest.position.digest = [8; 32];
        let mut missing_key_id = valid.clone();
        missing_key_id.provider_key_id.clear();
        let mut oversized_key_id = valid.clone();
        oversized_key_id.provider_key_id = "k".repeat(MAX_PROVIDER_KEY_ID_BYTES + 1);
        let mut missing_time = valid.clone();
        missing_time.trusted_time_unix_ms = 0;
        let mut missing_signature = valid.clone();
        missing_signature.signature.clear();
        let mut oversized_signature = valid.clone();
        oversized_signature.signature = vec![1; 4097];

        for invalid in [
            wrong_sequence,
            wrong_digest,
            missing_key_id,
            oversized_key_id,
            missing_time,
            missing_signature,
            oversized_signature,
        ] {
            assert_eq!(
                validate_anchor_receipt(&request, &invalid),
                Err(AnchorError::InvalidReceipt)
            );
        }
        assert_eq!(validate_anchor_receipt(&request, &valid), Ok(()));
    }

    struct AcceptReceiptVerifier;

    impl AnchorReceiptVerifier for AcceptReceiptVerifier {
        fn verify(&self, receipt: &AnchorReceipt) -> Result<(), AnchorError> {
            if receipt.signature == vec![0xA5] && receipt.provider_key_id == "fake-test-key" {
                Ok(())
            } else {
                Err(AnchorError::ReceiptVerificationFailed)
            }
        }
    }

    struct RejectReceiptVerifier;

    impl AnchorReceiptVerifier for RejectReceiptVerifier {
        fn verify(&self, _receipt: &AnchorReceipt) -> Result<(), AnchorError> {
            Err(AnchorError::ReceiptVerificationFailed)
        }
    }

    #[tokio::test]
    async fn append_returns_verified_proof_only_after_cryptographic_verification() {
        let anchor = FakeAnchor::default();
        let request = checkpoint("tenant-a", 1, None, [7; 32], "request-verified");
        let proof = append_and_verify_anchor(&anchor, &AcceptReceiptVerifier, None, request)
            .await
            .unwrap();
        assert_eq!(proof.receipt().tenant_id, "tenant-a");
        assert_eq!(proof.receipt().position.sequence, 1);
    }

    #[tokio::test]
    async fn cryptographic_verification_failure_never_returns_verified_proof() {
        let anchor = FakeAnchor::default();
        let request = checkpoint("tenant-a", 1, None, [7; 32], "request-rejected");
        assert_eq!(
            append_and_verify_anchor(&anchor, &RejectReceiptVerifier, None, request,).await,
            Err(AnchorError::ReceiptVerificationFailed)
        );
        // The external provider may have accepted the append, but no local
        // authority transition is authorized without a verified proof.
        let current = anchor.read_current("tenant-a").await.unwrap().unwrap();
        assert_eq!(current.position.sequence, 1);
    }

    #[test]
    fn receipt_must_bind_exact_tenant_sequence_and_digest() {
        let request = checkpoint("tenant-a", 4, Some([1; 32]), [2; 32], "request-4");
        let wrong = AnchorReceipt {
            tenant_id: "tenant-b".into(),
            position: AnchorPosition {
                sequence: 4,
                digest: [2; 32],
            },
            provider_key_id: "provider-key".into(),
            trusted_time_unix_ms: 10,
            signature: vec![1],
        };
        assert_eq!(
            validate_anchor_receipt(&request, &wrong),
            Err(AnchorError::InvalidReceipt)
        );
    }

    #[tokio::test]
    async fn current_anchor_read_timeout_cancels_provider_and_fails_closed() {
        use std::future::pending;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        struct PendingReadAnchor {
            dropped: Arc<AtomicBool>,
        }

        impl ConsentAuditAnchor for PendingReadAnchor {
            fn compare_and_append<'a>(
                &'a self,
                _expected_previous: Option<AnchorPosition>,
                _checkpoint: ConsentAuditCheckpoint,
            ) -> Pin<Box<dyn Future<Output = Result<AnchorReceipt, AnchorError>> + Send + 'a>>
            {
                Box::pin(async { Err(AnchorError::Unavailable) })
            }

            fn read_current<'a>(
                &'a self,
                _tenant_id: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<Option<AnchorReceipt>, AnchorError>> + Send + 'a>>
            {
                let guard = DropFlag(Arc::clone(&self.dropped));
                Box::pin(async move {
                    let _guard = guard;
                    pending::<Result<Option<AnchorReceipt>, AnchorError>>().await
                })
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let anchor = PendingReadAnchor {
            dropped: Arc::clone(&dropped),
        };
        let result = read_and_verify_current_anchor_with_timeout(
            &anchor,
            &AcceptReceiptVerifier,
            "tenant-a",
            Duration::from_millis(5),
        )
        .await;

        assert_eq!(result, Err(AnchorError::Unavailable));
        assert!(
            dropped.load(Ordering::SeqCst),
            "timed-out current-anchor read must drop the provider future"
        );
    }

    #[tokio::test]
    async fn current_anchor_read_never_returns_unverified_or_misbound_receipt() {
        let anchor = FakeAnchor::default();
        let request = checkpoint("tenant-a", 1, None, [7; 32], "read-reject-test");
        run(anchor.compare_and_append(None, request)).unwrap();

        assert_eq!(
            read_and_verify_current_anchor(&anchor, &RejectReceiptVerifier, "tenant-a").await,
            Err(AnchorError::ReceiptVerificationFailed)
        );

        let misbound = AnchorReceipt {
            tenant_id: "tenant-b".into(),
            position: AnchorPosition {
                sequence: 1,
                digest: [7; 32],
            },
            provider_key_id: "fake-test-key".into(),
            trusted_time_unix_ms: 1,
            signature: vec![0xA5],
        };
        anchor
            .tenants
            .lock()
            .unwrap()
            .insert("tenant-a".into(), misbound);

        assert_eq!(
            read_and_verify_current_anchor(&anchor, &AcceptReceiptVerifier, "tenant-a").await,
            Err(AnchorError::InvalidReceipt)
        );
    }

    #[tokio::test]
    async fn current_anchor_read_is_tenant_bound_and_signature_verified() {
        let anchor = FakeAnchor::default();
        let checkpoint = checkpoint("tenant-a", 1, None, [7; 32], "read-test");
        run(anchor.compare_and_append(None, checkpoint)).unwrap();

        let verified = read_and_verify_current_anchor(&anchor, &AcceptReceiptVerifier, "tenant-a")
            .await
            .unwrap()
            .expect("existing checkpoint should be returned");
        assert_eq!(verified.receipt().tenant_id, "tenant-a");
        assert_eq!(verified.receipt().position.sequence, 1);

        assert_eq!(
            read_and_verify_current_anchor(&anchor, &AcceptReceiptVerifier, "tenant-b")
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            read_and_verify_current_anchor(&anchor, &AcceptReceiptVerifier, "../tenant").await,
            Err(AnchorError::InvalidCheckpoint)
        );
    }
}
