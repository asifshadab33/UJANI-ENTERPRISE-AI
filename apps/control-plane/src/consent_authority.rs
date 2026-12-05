//! Orchestrates the pending -> externally anchored -> locally confirmed consent boundary.
//!
//! This is a coordinator, not an external anchor provider or database adapter.
//! Production implementations must use a separately administered monotonic
//! compare-and-append service and a tenant-scoped PostgreSQL transaction store.

use std::future::Future;
use std::pin::Pin;

use crate::consent_anchor::{
    append_and_verify_anchor, AnchorError, AnchorPosition, AnchorReceiptVerifier,
    ConsentAuditAnchor, ConsentAuditCheckpoint, VerifiedAnchorReceipt,
};
use ujani_enterprise_policy::operator_control_plane::{
    OperatorRole, OperatorSessionClaims, OperatorSessionVerifier,
};
use ujani_enterprise_policy::operator_session_revocation::{
    OperatorSessionRevocationStore, RevocableOperatorSessionVerifier,
};

/// Marker for verifiers that perform durable nonce-revocation checks on every request.
/// The standard implementation is RevocableOperatorSessionVerifier; hosts may
/// implement this only for an equivalent fail-closed revocation-aware verifier.
pub trait RevocationCheckedOperatorSessionVerifier: OperatorSessionVerifier {}

impl<V, R> RevocationCheckedOperatorSessionVerifier
    for RevocableOperatorSessionVerifier<V, R>
where
    V: OperatorSessionVerifier,
    R: OperatorSessionRevocationStore,
{
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingCheckpointStoreError {
    Unavailable,
    IntegrityFailure,
    TenantMismatch,
    CommitNotConfirmed,
    SessionExpiredOrRevoked,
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
/// checkpoint under the session's tenant transaction. Marking must compare the
/// exact pending sequence/digest/idempotency tuple and persist the verified
/// receipt in one transaction. It must not grant consent before that commit.
/// At commit time it must re-check this session's nonce revocation and expiry
/// against the database clock, not reuse the caller's earlier timestamp.
pub trait PendingConsentCheckpointStore: Send + Sync {
    fn load_pending<'a>(
        &'a self,
        session: &'a OperatorSessionClaims,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<Option<ConsentAuditCheckpoint>, PendingCheckpointStoreError>>
                + Send
                + 'a,
        >,
    >;

    fn mark_anchored<'a>(
        &'a self,
        session: &'a OperatorSessionClaims,
        checkpoint: &'a ConsentAuditCheckpoint,
        receipt: &'a VerifiedAnchorReceipt,
    ) -> Pin<Box<dyn Future<Output = Result<(), PendingCheckpointStoreError>> + Send + 'a>>;
}

/// Complete the two-authority checkpoint handshake using an already authenticated
/// operator session. Production must inject a RevocableOperatorSessionVerifier,
/// not a signature-only verifier. The external receipt is cryptographically
/// verified before the local store may mark the checkpoint anchored.
pub async fn anchor_pending_consent_checkpoint<S, A, V, SV>(
    store: &S,
    anchor: &A,
    receipt_verifier: &V,
    session_verifier: &SV,
    session_token: &str,
    now_unix_ms: u64,
) -> Result<VerifiedAnchorReceipt, ConsentAnchorWorkflowError>
where
    S: PendingConsentCheckpointStore,
    A: ConsentAuditAnchor,
    V: AnchorReceiptVerifier,
    SV: RevocationCheckedOperatorSessionVerifier,
{
    if session_token.is_empty() || session_token.len() > 8 * 1024 {
        return Err(ConsentAnchorWorkflowError::Forbidden);
    }
    let session = session_verifier
        .verify_session(session_token, now_unix_ms)
        .map_err(|_| ConsentAnchorWorkflowError::Forbidden)?;
    if session.role != OperatorRole::Administrator || now_unix_ms >= session.expires_at_unix_ms {
        return Err(ConsentAnchorWorkflowError::Forbidden);
    }

    let checkpoint = store
        .load_pending(&session)
        .await
        .map_err(ConsentAnchorWorkflowError::Store)?
        .ok_or(ConsentAnchorWorkflowError::NoPendingCheckpoint)?;
    if checkpoint.tenant_id != session.tenant_id {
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

    let verified = append_and_verify_anchor(
        anchor,
        receipt_verifier,
        expected_previous,
        checkpoint.clone(),
    )
    .await
    .map_err(ConsentAnchorWorkflowError::Anchor)?;

    store
        .mark_anchored(&session, &checkpoint, &verified)
        .await
        .map_err(ConsentAnchorWorkflowError::Store)?;

    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consent_anchor::{AnchorReceipt, CHECKPOINT_SCHEMA_VERSION};
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex;
    use ujani_enterprise_policy::operator_control_plane::{
        OperatorSessionKeyRing, OperatorSessionProviderVerifier,
    };

    struct Store {
        checkpoint: Mutex<Option<ConsentAuditCheckpoint>>,
        anchored: Mutex<bool>,
        fail_mark: bool,
        database_now_unix_ms: u64,
        revoked: bool,
    }

    impl PendingConsentCheckpointStore for Store {
        fn load_pending<'a>(
            &'a self,
            session: &'a OperatorSessionClaims,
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
            let result = if session.tenant_id == "tenant-a" {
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
            session: &'a OperatorSessionClaims,
            checkpoint: &'a ConsentAuditCheckpoint,
            receipt: &'a VerifiedAnchorReceipt,
        ) -> Pin<Box<dyn Future<Output = Result<(), PendingCheckpointStoreError>> + Send + 'a>>
        {
            let result = (|| {
                if self.revoked || session.expires_at_unix_ms <= self.database_now_unix_ms {
                    return Err(PendingCheckpointStoreError::SessionExpiredOrRevoked);
                }
                if self.fail_mark {
                    return Err(PendingCheckpointStoreError::Unavailable);
                }
                if session.tenant_id != checkpoint.tenant_id
                    || session.nonce != [9; 16]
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
                    .map(|receipt| receipt.position.clone());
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
                    || checkpoint.previous_digest != actual.as_ref().map(|position| position.digest)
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
                .map(|values| values.get(tenant_id).cloned())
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

    fn session(
        role: OperatorRole,
    ) -> (
        RevocableOperatorSessionVerifier<
            OperatorSessionProviderVerifier<OperatorSessionKeyRing>,
            MemoryRevocations,
        >,
        String,
    ) {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("OS CSPRNG should be available in tests");
        let signer = OperatorSessionProviderVerifier::new(
            OperatorSessionKeyRing::new("test-session-key", vec![("test-session-key".into(), key)])
                .unwrap(),
        );
        let claims = OperatorSessionClaims {
            subject_id: "subject-a".into(),
            tenant_id: "tenant-a".into(),
            role,
            issued_at_unix_ms: 1_000_000,
            expires_at_unix_ms: 1_100_000,
            nonce: [9; 16],
        };
        let token = signer
            .mint_after_identity_verification(&claims, 1_000_000)
            .unwrap();
        let verifier =
            RevocableOperatorSessionVerifier::new(signer, MemoryRevocations::default());
        (verifier, token)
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
            database_now_unix_ms: 1_000_001,
            revoked: false,
        };
        let (session_verifier, token) = session(OperatorRole::Administrator);
        let result = anchor_pending_consent_checkpoint(
            &store,
            &Anchor::default(),
            &Verify(true),
            &session_verifier,
            &token,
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
            database_now_unix_ms: 1_000_001,
            revoked: false,
        };
        let (session_verifier, token) = session(OperatorRole::Administrator);
        let result = anchor_pending_consent_checkpoint(
            &store,
            &Anchor::default(),
            &Verify(false),
            &session_verifier,
            &token,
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
            database_now_unix_ms: 1_000_001,
            revoked: false,
        };
        let (session_verifier, token) = session(OperatorRole::Administrator);
        let result = anchor_pending_consent_checkpoint(
            &store,
            &Anchor::default(),
            &Verify(true),
            &session_verifier,
            &token,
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
            database_now_unix_ms: 1_000_001,
            revoked: false,
        };
        let (session_verifier, token) = session(OperatorRole::Administrator);
        let first = anchor_pending_consent_checkpoint(
            &first_store,
            &anchor,
            &Verify(true),
            &session_verifier,
            &token,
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
            database_now_unix_ms: 1_000_001,
            revoked: false,
        };
        let retried = anchor_pending_consent_checkpoint(
            &retry_store,
            &anchor,
            &Verify(true),
            &session_verifier,
            &token,
            1_000_002,
        )
        .await
        .unwrap();
        assert_eq!(retried.receipt().position.sequence, 1);
        assert_eq!(retried.receipt().position.digest, [8; 32]);
        assert!(*retry_store.anchored.lock().unwrap());
    }

    #[tokio::test]
    async fn commit_time_expiry_or_revocation_keeps_local_authority_pending() {
        let (session_verifier, token) = session(OperatorRole::Administrator);
        let expired_store = Store {
            checkpoint: Mutex::new(Some(pending())),
            anchored: Mutex::new(false),
            fail_mark: false,
            database_now_unix_ms: 1_100_000,
            revoked: false,
        };
        let expired_result = anchor_pending_consent_checkpoint(
            &expired_store,
            &Anchor::default(),
            &Verify(true),
            &session_verifier,
            &token,
            1_000_001,
        )
        .await;
        assert_eq!(
            expired_result,
            Err(ConsentAnchorWorkflowError::Store(
                PendingCheckpointStoreError::SessionExpiredOrRevoked
            ))
        );
        assert!(!*expired_store.anchored.lock().unwrap());

        let revoked_store = Store {
            checkpoint: Mutex::new(Some(pending())),
            anchored: Mutex::new(false),
            fail_mark: false,
            database_now_unix_ms: 1_000_001,
            revoked: true,
        };
        let revoked_result = anchor_pending_consent_checkpoint(
            &revoked_store,
            &Anchor::default(),
            &Verify(true),
            &session_verifier,
            &token,
            1_000_001,
        )
        .await;
        assert_eq!(
            revoked_result,
            Err(ConsentAnchorWorkflowError::Store(
                PendingCheckpointStoreError::SessionExpiredOrRevoked
            ))
        );
        assert!(!*revoked_store.anchored.lock().unwrap());
    }

    #[derive(Default)]
    struct MemoryRevocations(Mutex<HashSet<(String, String, [u8; 16])>>);

    impl OperatorSessionRevocationStore for MemoryRevocations {
        fn is_revoked(
            &self,
            tenant_id: &str,
            subject_id: &str,
            nonce: &[u8; 16],
            _now_unix_ms: u64,
        ) -> Result<
            bool,
            ujani_enterprise_policy::operator_session_revocation::SessionRevocationStoreError,
        > {
            let entries = self.0.lock().map_err(|_| {
                ujani_enterprise_policy::operator_session_revocation::SessionRevocationStoreError::IntegrityFailure
            })?;
            Ok(entries.contains(&(tenant_id.to_owned(), subject_id.to_owned(), *nonce)))
        }

        fn revoke(
            &self,
            tenant_id: &str,
            subject_id: &str,
            nonce: &[u8; 16],
            expires_at_unix_ms: u64,
            now_unix_ms: u64,
        ) -> Result<
            (),
            ujani_enterprise_policy::operator_session_revocation::SessionRevocationStoreError,
        > {
            if expires_at_unix_ms <= now_unix_ms {
                return Err(
                    ujani_enterprise_policy::operator_session_revocation::SessionRevocationStoreError::IntegrityFailure,
                );
            }
            let mut entries = self.0.lock().map_err(|_| {
                ujani_enterprise_policy::operator_session_revocation::SessionRevocationStoreError::IntegrityFailure
            })?;
            entries.insert((tenant_id.to_owned(), subject_id.to_owned(), *nonce));
            Ok(())
        }
    }

    struct RejectSession;

    impl OperatorSessionVerifier for RejectSession {
        fn verify_session(
            &self,
            _token: &str,
            _now_unix_ms: u64,
        ) -> Result<
            OperatorSessionClaims,
            ujani_enterprise_policy::operator_control_plane::OperatorAuthError,
        > {
            Err(
                ujani_enterprise_policy::operator_control_plane::OperatorAuthError::InvalidSignature,
            )
        }
    }

    impl RevocationCheckedOperatorSessionVerifier for RejectSession {}

    #[tokio::test]
    async fn invalid_or_revoked_session_is_rejected_before_external_anchor_append() {
        let store = Store {
            checkpoint: Mutex::new(Some(pending())),
            anchored: Mutex::new(false),
            fail_mark: false,
            database_now_unix_ms: 1_000_001,
            revoked: false,
        };
        let anchor = Anchor::default();
        let result = anchor_pending_consent_checkpoint(
            &store,
            &anchor,
            &Verify(true),
            &RejectSession,
            "untrusted-or-revoked-session",
            1_000_001,
        )
        .await;
        assert_eq!(result, Err(ConsentAnchorWorkflowError::Forbidden));
        assert!(anchor.read_current("tenant-a").await.unwrap().is_none());
        assert!(!*store.anchored.lock().unwrap());
    }

    #[tokio::test]
    async fn durable_nonce_revocation_is_checked_before_external_anchor_append() {
        let store = Store {
            checkpoint: Mutex::new(Some(pending())),
            anchored: Mutex::new(false),
            fail_mark: false,
            database_now_unix_ms: 1_000_003,
            revoked: false,
        };
        let (session_verifier, token) = session(OperatorRole::Administrator);
        session_verifier.revoke_token(&token, 1_000_002).unwrap();
        let anchor = Anchor::default();
        let result = anchor_pending_consent_checkpoint(
            &store,
            &anchor,
            &Verify(true),
            &session_verifier,
            &token,
            1_000_003,
        )
        .await;
        assert_eq!(result, Err(ConsentAnchorWorkflowError::Forbidden));
        assert!(anchor.read_current("tenant-a").await.unwrap().is_none());
        assert!(!*store.anchored.lock().unwrap());
    }

    #[tokio::test]
    async fn viewer_and_expired_admin_cannot_anchor() {
        let store = Store {
            checkpoint: Mutex::new(Some(pending())),
            anchored: Mutex::new(false),
            fail_mark: false,
            database_now_unix_ms: 1_000_001,
            revoked: false,
        };
        let (viewer_verifier, viewer_token) = session(OperatorRole::Viewer);
        assert_eq!(
            anchor_pending_consent_checkpoint(
                &store,
                &Anchor::default(),
                &Verify(true),
                &viewer_verifier,
                &viewer_token,
                1_000_001
            )
            .await,
            Err(ConsentAnchorWorkflowError::Forbidden)
        );

        let (admin_verifier, admin_token) = session(OperatorRole::Administrator);
        assert_eq!(
            anchor_pending_consent_checkpoint(
                &store,
                &Anchor::default(),
                &Verify(true),
                &admin_verifier,
                &admin_token,
                1_100_000
            )
            .await,
            Err(ConsentAnchorWorkflowError::Forbidden)
        );
    }
}
