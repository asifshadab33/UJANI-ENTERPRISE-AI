//! Orchestrates the pending -> externally anchored -> locally confirmed consent boundary.
//!
//! This is a coordinator, not an external anchor provider or database adapter.
//! Production implementations must use a separately administered monotonic
//! compare-and-append service and a tenant-scoped PostgreSQL transaction store.

use std::future::Future;
use std::pin::Pin;

use crate::authenticated_principal::{OperatorRole, VerifiedPrincipal};
use crate::consent_anchor::{
    append_and_verify_anchor, AnchorError, AnchorPosition, AnchorReceiptVerifier,
    ConsentAuditAnchor, ConsentAuditCheckpoint, VerifiedAnchorReceipt,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingCheckpointStoreError {
    Unavailable,
    IntegrityFailure,
    TenantMismatch,
    CommitNotConfirmed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsentAnchorWorkflowError {
    Forbidden,
    NoPendingCheckpoint,
    InvalidPendingCheckpoint,
    Anchor(AnchorError),
    Store(PendingCheckpointStoreError),
}

/// Durable local store contract. Loading must read the authoritative pending
/// checkpoint under the principal's tenant transaction. Marking must compare
/// the exact pending sequence/digest/idempotency tuple and persist the verified
/// receipt in one transaction. It must not grant consent before that commit. At commit time it must re-check the principal's expiry and durable revocation state against the database clock, not reuse the caller's earlier timestamp; an expired/revoked session must fail closed.
pub trait PendingConsentCheckpointStore: Send + Sync {
    fn load_pending<'a>(
        &'a self,
        principal: &'a VerifiedPrincipal,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<Option<ConsentAuditCheckpoint>, PendingCheckpointStoreError>>
                + Send
                + 'a,
        >,
    >;

    fn mark_anchored<'a>(
        &'a self,
        principal: &'a VerifiedPrincipal,
        checkpoint: &'a ConsentAuditCheckpoint,
        receipt: &'a VerifiedAnchorReceipt,
    ) -> Pin<Box<dyn Future<Output = Result<(), PendingCheckpointStoreError>> + Send + 'a>>;
}

/// Complete the two-authority checkpoint handshake. Only an administrator can
/// initiate it. The external receipt is cryptographically verified before the
/// local store may mark the checkpoint anchored. Any outage or ambiguous commit
/// leaves local consent authority pending; retry uses the same idempotency key.
pub async fn anchor_pending_consent_checkpoint<S, A, V>(
    store: &S,
    anchor: &A,
    verifier: &V,
    principal: &VerifiedPrincipal,
    now_unix_ms: u64,
) -> Result<VerifiedAnchorReceipt, ConsentAnchorWorkflowError>
where
    S: PendingConsentCheckpointStore,
    A: ConsentAuditAnchor,
    V: AnchorReceiptVerifier,
{
    if principal.role() != OperatorRole::Administrator
        || now_unix_ms >= principal.expires_at_unix_ms()
    {
        return Err(ConsentAnchorWorkflowError::Forbidden);
    }

    let checkpoint = store
        .load_pending(principal)
        .await
        .map_err(ConsentAnchorWorkflowError::Store)?
        .ok_or(ConsentAnchorWorkflowError::NoPendingCheckpoint)?;
    if checkpoint.tenant_id != principal.tenant_id() {
        return Err(ConsentAnchorWorkflowError::InvalidPendingCheckpoint);
    }

    let expected_previous = match (checkpoint.sequence, checkpoint.previous_digest) {
        (1, None) => None,
        (sequence, Some(digest)) if sequence > 1 => Some(AnchorPosition {
            sequence: sequence - 1,
            digest,
        }),
        _ => return Err(ConsentAnchorWorkflowError::InvalidPendingCheckpoint),
    };

    let verified =
        append_and_verify_anchor(anchor, verifier, expected_previous, checkpoint.clone())
            .await
            .map_err(ConsentAnchorWorkflowError::Anchor)?;

    store
        .mark_anchored(principal, &checkpoint, &verified)
        .await
        .map_err(ConsentAnchorWorkflowError::Store)?;

    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consent_anchor::{AnchorReceipt, CHECKPOINT_SCHEMA_VERSION};
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct Store {
        checkpoint: Mutex<Option<ConsentAuditCheckpoint>>,
        anchored: Mutex<bool>,
        fail_mark: bool,
    }

    impl PendingConsentCheckpointStore for Store {
        fn load_pending<'a>(
            &'a self,
            principal: &'a VerifiedPrincipal,
        ) -> Pin<
            Box<
                dyn Future<
                        Output = Result<
                            Option<ConsentAuditCheckpoint>,
                            PendingCheckpointStoreError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            let result = if principal.tenant_id() == "tenant-a" {
                self.checkpoint
                    .lock()
                    .map(|value| value.clone())
                    .map_err(|_| PendingCheckpointStoreError::Unavailable)
            } else {
                Err(PendingCheckpointStoreError::TenantMismatch)
            };
            Box::pin(std::future::ready(result))
        }

        fn mark_anchored<'a>(
            &'a self,
            principal: &'a VerifiedPrincipal,
            checkpoint: &'a ConsentAuditCheckpoint,
            receipt: &'a VerifiedAnchorReceipt,
        ) -> Pin<Box<dyn Future<Output = Result<(), PendingCheckpointStoreError>> + Send + 'a>>
        {
            let result = (|| {
                if self.fail_mark {
                    return Err(PendingCheckpointStoreError::Unavailable);
                }
                if principal.tenant_id() != checkpoint.tenant_id
                    || receipt.receipt().tenant_id != checkpoint.tenant_id
                    || receipt.receipt().position.sequence != checkpoint.sequence
                    || receipt.receipt().position.digest != checkpoint.chain_head_digest
                {
                    return Err(PendingCheckpointStoreError::TenantMismatch);
                }
                let current = self
                    .checkpoint
                    .lock()
                    .map_err(|_| PendingCheckpointStoreError::Unavailable)?;
                if current.as_ref() != Some(checkpoint) {
                    return Err(PendingCheckpointStoreError::IntegrityFailure);
                }
                *self
                    .anchored
                    .lock()
                    .map_err(|_| PendingCheckpointStoreError::Unavailable)? = true;
                Ok(())
            })();
            Box::pin(std::future::ready(result))
        }
    }

    #[derive(Default)]
    struct Anchor {
        current: Mutex<HashMap<String, AnchorReceipt>>,
        idempotency: Mutex<HashMap<(String, String), (ConsentAuditCheckpoint, AnchorReceipt)>>,
    }
    impl ConsentAuditAnchor for Anchor {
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
                let mut current = self.current.lock().map_err(|_| AnchorError::Unavailable)?;
                let actual = current
                    .get(&checkpoint.tenant_id)
                    .map(|r| r.position.clone());
                if actual != expected_previous {
                    return Err(AnchorError::StalePredecessor);
                }
                let expected_sequence = match actual.as_ref() {
                    Some(position) => position
                        .sequence
                        .checked_add(1)
                        .ok_or(AnchorError::ForkOrSequenceConflict)?,
                    None => 1,
                };
                if checkpoint.sequence != expected_sequence
                    || checkpoint.previous_digest != actual.as_ref().map(|p| p.digest)
                {
                    return Err(AnchorError::ForkOrSequenceConflict);
                }
                let receipt = AnchorReceipt {
                    tenant_id: checkpoint.tenant_id.clone(),
                    position: AnchorPosition {
                        sequence: checkpoint.sequence,
                        digest: checkpoint.chain_head_digest,
                    },
                    provider_key_id: "customer-anchor-key".into(),
                    trusted_time_unix_ms: 100,
                    signature: vec![1; 64],
                };
                current.insert(checkpoint.tenant_id.clone(), receipt.clone());
                idempotency.insert(idem_key, (checkpoint, receipt.clone()));
                Ok(receipt)
            })();
            Box::pin(std::future::ready(result))
        }
        fn read_current<'a>(
            &'a self,
            tenant_id: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Option<AnchorReceipt>, AnchorError>> + Send + 'a>>
        {
            let result = self
                .current
                .lock()
                .map(|v| v.get(tenant_id).cloned())
                .map_err(|_| AnchorError::Unavailable);
            Box::pin(std::future::ready(result))
        }
    }

    struct Verify(bool);
    impl AnchorReceiptVerifier for Verify {
        fn verify(&self, _receipt: &AnchorReceipt) -> Result<(), AnchorError> {
            if self.0 {
                Ok(())
            } else {
                Err(AnchorError::ReceiptVerificationFailed)
            }
        }
    }

    struct TestIdentityVerifier(OperatorRole);
    impl crate::authenticated_principal::IdentityAssertionVerifier for TestIdentityVerifier {
        fn verify(
            &self,
            assertion: &[u8],
            _now_unix_ms: u64,
        ) -> Result<
            crate::authenticated_principal::VerifiedIdentityClaims,
            crate::authenticated_principal::IdentityError,
        > {
            if assertion != b"verified-test-assertion" {
                return Err(crate::authenticated_principal::IdentityError::InvalidAssertion);
            }
            Ok(crate::authenticated_principal::VerifiedIdentityClaims {
                issuer: "https://idp.example.test".into(),
                audience: "ujani-enterprise".into(),
                subject_id: "subject-a".into(),
                tenant_id: "tenant-a".into(),
                role: self.0,
                issued_at_unix_ms: 999_900,
                expires_at_unix_ms: 1_100_000,
                tenant_membership_verified: true,
                account_active: true,
                required_authentication_satisfied: true,
            })
        }
    }

    fn principal(role: OperatorRole) -> VerifiedPrincipal {
        use crate::authenticated_principal::{authenticate_identity, IdentityPolicy};
        authenticate_identity(
            &TestIdentityVerifier(role),
            &IdentityPolicy {
                issuer: "https://idp.example.test".into(),
                audience: "ujani-enterprise".into(),
            },
            b"verified-test-assertion",
            1_000_000,
        )
        .unwrap()
    }

    fn pending() -> ConsentAuditCheckpoint {
        ConsentAuditCheckpoint {
            schema_version: CHECKPOINT_SCHEMA_VERSION,
            tenant_id: "tenant-a".into(),
            sequence: 1,
            previous_digest: None,
            chain_head_digest: [8; 32],
            idempotency_key: "consent-append-01".into(),
        }
    }

    #[tokio::test]
    async fn local_authority_changes_only_after_verified_external_receipt() {
        let store = Store {
            checkpoint: Mutex::new(Some(pending())),
            anchored: Mutex::new(false),
            fail_mark: false,
        };
        let result = anchor_pending_consent_checkpoint(
            &store,
            &Anchor::default(),
            &Verify(true),
            &principal(OperatorRole::Administrator),
            1_000_001,
        )
        .await;
        assert!(result.is_ok());
        assert!(*store.anchored.lock().unwrap());
    }

    #[tokio::test]
    async fn invalid_receipt_or_local_commit_failure_never_marks_authority() {
        let store = Store {
            checkpoint: Mutex::new(Some(pending())),
            anchored: Mutex::new(false),
            fail_mark: false,
        };
        let result = anchor_pending_consent_checkpoint(
            &store,
            &Anchor::default(),
            &Verify(false),
            &principal(OperatorRole::Administrator),
            1_000_001,
        )
        .await;
        assert_eq!(
            result,
            Err(ConsentAnchorWorkflowError::Anchor(
                AnchorError::ReceiptVerificationFailed
            ))
        );
        assert!(!*store.anchored.lock().unwrap());

        let store = Store {
            checkpoint: Mutex::new(Some(pending())),
            anchored: Mutex::new(false),
            fail_mark: true,
        };
        let result = anchor_pending_consent_checkpoint(
            &store,
            &Anchor::default(),
            &Verify(true),
            &principal(OperatorRole::Administrator),
            1_000_001,
        )
        .await;
        assert_eq!(
            result,
            Err(ConsentAnchorWorkflowError::Store(
                PendingCheckpointStoreError::Unavailable
            ))
        );
        assert!(!*store.anchored.lock().unwrap());
    }

    #[tokio::test]
    async fn local_commit_retry_reuses_same_external_anchor_receipt() {
        let anchor = Anchor::default();
        let first_store = Store {
            checkpoint: Mutex::new(Some(pending())),
            anchored: Mutex::new(false),
            fail_mark: true,
        };
        let admin = principal(OperatorRole::Administrator);

        let first = anchor_pending_consent_checkpoint(
            &first_store,
            &anchor,
            &Verify(true),
            &admin,
            1_000_001,
        )
        .await;
        assert_eq!(
            first,
            Err(ConsentAnchorWorkflowError::Store(
                PendingCheckpointStoreError::Unavailable
            ))
        );
        assert!(!*first_store.anchored.lock().unwrap());

        // The anchor has already committed. Retrying the identical checkpoint
        // and idempotency key must return the original receipt, not append a fork.
        let retry_store = Store {
            checkpoint: Mutex::new(Some(pending())),
            anchored: Mutex::new(false),
            fail_mark: false,
        };
        let retried = anchor_pending_consent_checkpoint(
            &retry_store,
            &anchor,
            &Verify(true),
            &admin,
            1_000_002,
        )
        .await
        .unwrap();
        assert_eq!(retried.receipt().position.sequence, 1);
        assert_eq!(retried.receipt().position.digest, [8; 32]);
        assert!(*retry_store.anchored.lock().unwrap());
    }

    #[tokio::test]
    async fn viewer_and_expired_admin_cannot_anchor() {
        let store = Store {
            checkpoint: Mutex::new(Some(pending())),
            anchored: Mutex::new(false),
            fail_mark: false,
        };
        assert_eq!(
            anchor_pending_consent_checkpoint(
                &store,
                &Anchor::default(),
                &Verify(true),
                &principal(OperatorRole::Viewer),
                1_000_001
            )
            .await,
            Err(ConsentAnchorWorkflowError::Forbidden)
        );
        let admin = principal(OperatorRole::Administrator);
        assert_eq!(
            anchor_pending_consent_checkpoint(
                &store,
                &Anchor::default(),
                &Verify(true),
                &admin,
                admin.expires_at_unix_ms()
            )
            .await,
            Err(ConsentAnchorWorkflowError::Forbidden)
        );
    }
}
