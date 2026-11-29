//! Tenant-partition key primitives for the future Enterprise cache.
//!
//! This module is intentionally not a cache, authenticator or authorization engine.
//! Callers must authenticate and authorize against live server-side identity/RBAC
//! before every lookup. Cached values must never grant access or schedule work.

const PARTITION_DOMAIN: &[u8] = b"UJANI-ENTERPRISE-CACHE-PARTITION-V1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheDataClassification {
    Public,
    Internal,
    Confidential,
    Restricted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachePartition {
    pub tenant_id: String,
    pub site_id: Option<String>,
    pub principal_id: String,
    pub device_id: Option<String>,
    pub enrollment_generation: Option<u64>,
    pub resource_scope: String,
    pub classification: CacheDataClassification,
    pub schema_version: u32,
    pub policy_version: String,
    pub provider_version: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CachePartitionError {
    InvalidIdentifier,
    IncompleteDeviceBinding,
    InvalidVersion,
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}

fn append_field(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u32).to_be_bytes());
    output.extend_from_slice(value);
}

impl CachePartition {
    pub fn validate(&self) -> Result<(), CachePartitionError> {
        let identifiers = [
            Some(self.tenant_id.as_str()),
            self.site_id.as_deref(),
            Some(self.principal_id.as_str()),
            self.device_id.as_deref(),
            Some(self.resource_scope.as_str()),
            Some(self.policy_version.as_str()),
            Some(self.provider_version.as_str()),
        ];
        if identifiers
            .into_iter()
            .flatten()
            .any(|value| !valid_identifier(value))
        {
            return Err(CachePartitionError::InvalidIdentifier);
        }
        if self.device_id.is_some() != self.enrollment_generation.is_some() {
            return Err(CachePartitionError::IncompleteDeviceBinding);
        }
        if self.schema_version == 0 {
            return Err(CachePartitionError::InvalidVersion);
        }
        Ok(())
    }

    /// Return deterministic, domain-separated key material.
    ///
    /// The caller should hash this material with a collision-resistant digest before
    /// using it as a storage key. Length-prefixing prevents delimiter ambiguity.
    pub fn canonical_key_material(&self) -> Result<Vec<u8>, CachePartitionError> {
        self.validate()?;
        let mut output = PARTITION_DOMAIN.to_vec();
        for value in [
            Some(self.tenant_id.as_str()),
            self.site_id.as_deref(),
            Some(self.principal_id.as_str()),
            self.device_id.as_deref(),
            Some(self.resource_scope.as_str()),
            Some(match self.classification {
                CacheDataClassification::Public => "public",
                CacheDataClassification::Internal => "internal",
                CacheDataClassification::Confidential => "confidential",
                CacheDataClassification::Restricted => "restricted",
            }),
            Some(self.policy_version.as_str()),
            Some(self.provider_version.as_str()),
        ] {
            match value {
                Some(value) => {
                    output.push(1);
                    append_field(&mut output, value.as_bytes());
                }
                None => output.push(0),
            }
        }
        output.extend_from_slice(&self.enrollment_generation.unwrap_or_default().to_be_bytes());
        output.extend_from_slice(&self.schema_version.to_be_bytes());
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn partition(tenant: &str) -> CachePartition {
        CachePartition {
            tenant_id: tenant.into(),
            site_id: Some("site-a".into()),
            principal_id: "service-operator".into(),
            device_id: Some("device-01".into()),
            enrollment_generation: Some(7),
            resource_scope: "fleet-health".into(),
            classification: CacheDataClassification::Internal,
            schema_version: 1,
            policy_version: "policy-v1".into(),
            provider_version: "agent-v1".into(),
        }
    }

    #[test]
    fn tenant_and_device_generation_are_bound_into_partition_key() {
        let base = partition("tenant-a").canonical_key_material().unwrap();
        assert_ne!(
            base,
            partition("tenant-b").canonical_key_material().unwrap()
        );

        let mut rotated = partition("tenant-a");
        rotated.enrollment_generation = Some(8);
        assert_ne!(base, rotated.canonical_key_material().unwrap());
    }

    #[test]
    fn device_id_and_enrollment_generation_must_be_present_together() {
        let mut value = partition("tenant-a");
        value.enrollment_generation = None;
        assert_eq!(
            value.validate(),
            Err(CachePartitionError::IncompleteDeviceBinding)
        );
        value.device_id = None;
        assert!(value.validate().is_ok());
    }

    #[test]
    fn malformed_and_zero_version_partitions_fail_closed() {
        let mut value = partition("tenant-a");
        value.tenant_id = "../tenant-b".into();
        assert_eq!(
            value.validate(),
            Err(CachePartitionError::InvalidIdentifier)
        );
        value.tenant_id = "tenant-a".into();
        value.schema_version = 0;
        assert_eq!(value.validate(), Err(CachePartitionError::InvalidVersion));
    }

    #[test]
    fn field_length_prefixes_prevent_delimiter_collisions() {
        let mut first = partition("tenant-a");
        first.resource_scope = "ab".into();
        first.policy_version = "c".into();
        let mut second = partition("tenant-a");
        second.resource_scope = "a".into();
        second.policy_version = "bc".into();
        assert_ne!(
            first.canonical_key_material().unwrap(),
            second.canonical_key_material().unwrap()
        );
    }
}
