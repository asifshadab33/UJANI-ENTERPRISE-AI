//! Bridge from the policy crate's session-MAC port to protected integrity-key custody.
//!
//! This adapter never receives or exports key bytes. Production hosts should
//! inject the OS credential-manager or customer KMS/HSM implementation of
//! IntegrityKeyProvider; the in-memory test provider below is test-only.

use std::sync::Arc;
use ujani_enterprise_policy::integrity_key_provider::{
    IntegrityKeyProvider, IntegrityKeyProviderError, IntegrityKeyPurpose,
};
use ujani_enterprise_policy::operator_control_plane::{
    OperatorAuthError, OperatorSessionMacProvider,
};

pub struct ProtectedSessionMacProvider {
    keys: Arc<dyn IntegrityKeyProvider>,
}

impl ProtectedSessionMacProvider {
    pub fn new(keys: Arc<dyn IntegrityKeyProvider>) -> Self {
        Self { keys }
    }
}

impl OperatorSessionMacProvider for ProtectedSessionMacProvider {
    fn sign_active(&self, payload: &[u8]) -> Result<(String, Vec<u8>), OperatorAuthError> {
        let (key_id, tag) = self
            .keys
            .sign_active(IntegrityKeyPurpose::OperatorSession, payload)
            .map_err(map_provider_error)?;
        Ok((key_id, tag.to_vec()))
    }

    fn verify(
        &self,
        key_id: &str,
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), OperatorAuthError> {
        let tag: [u8; 32] = signature
            .try_into()
            .map_err(|_| OperatorAuthError::InvalidSignature)?;
        self.keys
            .verify(IntegrityKeyPurpose::OperatorSession, key_id, payload, &tag)
            .map_err(map_provider_error)
    }
}

fn map_provider_error(error: IntegrityKeyProviderError) -> OperatorAuthError {
    match error {
        IntegrityKeyProviderError::UnknownKey => OperatorAuthError::UnknownKeyId,
        IntegrityKeyProviderError::VerificationFailed => OperatorAuthError::InvalidSignature,
        IntegrityKeyProviderError::InvalidKeyId
        | IntegrityKeyProviderError::KeyAlreadyExists
        | IntegrityKeyProviderError::ActiveKeyCannotBeRetired
        | IntegrityKeyProviderError::EncryptionUnavailable
        | IntegrityKeyProviderError::EncryptionFailed
        | IntegrityKeyProviderError::Unavailable
        | IntegrityKeyProviderError::LockPoisoned => OperatorAuthError::InvalidKey,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct TestKeys {
        active: Mutex<String>,
    }

    impl IntegrityKeyProvider for TestKeys {
        fn provision_key(
            &self,
            _purpose: IntegrityKeyPurpose,
            _key_id: &str,
        ) -> Result<(), IntegrityKeyProviderError> {
            Ok(())
        }
        fn activate_key(
            &self,
            _purpose: IntegrityKeyPurpose,
            key_id: &str,
        ) -> Result<(), IntegrityKeyProviderError> {
            *self.active.lock().unwrap() = key_id.to_owned();
            Ok(())
        }
        fn sign_active(
            &self,
            purpose: IntegrityKeyPurpose,
            payload: &[u8],
        ) -> Result<(String, [u8; 32]), IntegrityKeyProviderError> {
            assert_eq!(purpose, IntegrityKeyPurpose::OperatorSession);
            let id = self.active.lock().unwrap().clone();
            let mut tag = [0u8; 32];
            for (i, byte) in payload.iter().enumerate() {
                tag[i % 32] ^= *byte;
            }
            Ok((id, tag))
        }
        fn verify(
            &self,
            purpose: IntegrityKeyPurpose,
            key_id: &str,
            payload: &[u8],
            tag: &[u8; 32],
        ) -> Result<(), IntegrityKeyProviderError> {
            assert_eq!(purpose, IntegrityKeyPurpose::OperatorSession);
            if *self.active.lock().unwrap() != key_id {
                return Err(IntegrityKeyProviderError::UnknownKey);
            }
            let mut expected = [0u8; 32];
            for (i, byte) in payload.iter().enumerate() {
                expected[i % 32] ^= *byte;
            }
            if &expected == tag {
                Ok(())
            } else {
                Err(IntegrityKeyProviderError::VerificationFailed)
            }
        }
        fn retire_key(
            &self,
            _purpose: IntegrityKeyPurpose,
            _key_id: &str,
        ) -> Result<(), IntegrityKeyProviderError> {
            Ok(())
        }
    }

    #[test]
    fn protected_provider_is_namespaced_and_rejects_bad_signatures() {
        let provider = ProtectedSessionMacProvider::new(Arc::new(TestKeys {
            active: Mutex::new("operator-key-v1".into()),
        }));
        let (key_id, signature) = provider.sign_active(b"session-payload").unwrap();
        assert_eq!(key_id, "operator-key-v1");
        provider
            .verify(&key_id, b"session-payload", &signature)
            .unwrap();
        assert_eq!(
            provider.verify(&key_id, b"changed", &signature),
            Err(OperatorAuthError::InvalidSignature)
        );
        assert_eq!(
            provider.verify(&key_id, b"session-payload", &[1, 2]),
            Err(OperatorAuthError::InvalidSignature)
        );
        assert_eq!(
            provider.verify("retired-key", b"session-payload", &signature),
            Err(OperatorAuthError::UnknownKeyId)
        );
    }
}
