//! Strict typed projection for the Enterprise model/runtime inventory v2 schema.
//!
//! The hosting service must run the shared Draft 2020-12 JSON Schema validator
//! before calling from_schema_validated_value, then run the authenticated
//! tenant transaction that rechecks key/consent/admin/replay generations and
//! persists the typed projection plus audit receipt. This module is not an
//! authentication, consent grant, persistence adapter or execution authority.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::HashSet;

pub const MODEL_RUNTIME_INVENTORY_V2_SCHEMA_VERSION: u16 = 2;
const MAX_SAFE_JSON_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_ACCELERATORS: usize = 32;
const MAX_RUNTIMES: usize = 16;
const MAX_MODELS: usize = 512;
const MAX_CAPABILITIES: usize = 16;
const MAX_MIME_TYPES: usize = 8;
const MAX_MODEL_SIZE_BYTES: u64 = 1_099_511_627_776;
const MAX_IMAGE_BYTES: u64 = 67_108_864;

/// A nullable property that is nevertheless required by the wire schema.
/// Unlike Option<T>, a missing field is rejected during deserialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredNullable<T>(pub Option<T>);

fn deserialize_required_nullable<'de, D, T>(
    deserializer: D,
) -> Result<RequiredNullable<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(RequiredNullable)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryEvidenceSource {
    RuntimeApi,
    OsApi,
    RuntimeMetadata,
    SignedCatalogue,
    PublishedCatalogue,
    Estimate,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryEvidenceConfidence {
    Verified,
    Reported,
    Estimated,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryV2Evidence {
    pub source: InventoryEvidenceSource,
    pub confidence: InventoryEvidenceConfidence,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub observed_at_unix_ms: RequiredNullable<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryCollectionScope {
    PersonalLocalOnly,
    OrganisationEnrolled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryOwnerConsent {
    NotRequiredLocalOnly,
    Granted,
    Revoked,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryOrganisationAuthorisation {
    NotApplicable,
    Authorised,
    Revoked,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryV2CollectionContext {
    pub scope: InventoryCollectionScope,
    pub owner_consent: InventoryOwnerConsent,
    pub organisation_authorisation: InventoryOrganisationAuthorisation,
    pub policy_version: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryOperatingSystem {
    Windows,
    Linux,
    Macos,
    Other,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryV2Platform {
    pub os: InventoryOperatingSystem,
    pub os_version: Option<String>,
    pub architecture: String,
    pub evidence: InventoryV2Evidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryAcceleratorKind {
    Gpu,
    Npu,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryV2Accelerator {
    pub kind: InventoryAcceleratorKind,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub vendor: RequiredNullable<String>,
    pub device_family: Option<String>,
    pub memory_mb: Option<u64>,
    pub runtime_api: Option<String>,
    pub evidence: InventoryV2Evidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryV2Hardware {
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub cpu_logical_cores: RequiredNullable<u16>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub memory_total_mb: RequiredNullable<u64>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub memory_available_mb: RequiredNullable<u64>,
    pub storage_free_mb: Option<u64>,
    pub accelerators: Vec<InventoryV2Accelerator>,
    pub evidence: InventoryV2Evidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryRuntimeAvailability {
    Available,
    Unavailable,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryRuntimeNetworkScope {
    LoopbackOnly,
    LocalSocket,
    EnterpriseInternal,
    NotApplicable,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryV2Runtime {
    pub runtime_id: String,
    pub provider: String,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub version: RequiredNullable<String>,
    pub availability: InventoryRuntimeAvailability,
    pub network_scope: InventoryRuntimeNetworkScope,
    pub evidence: InventoryV2Evidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryCapabilityName {
    Chat,
    Reasoning,
    Coding,
    Vision,
    Embeddings,
    ToolUse,
    Streaming,
    AudioInput,
    AudioOutput,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryCapabilityStatus {
    Supported,
    Unsupported,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryV2Capability {
    pub name: InventoryCapabilityName,
    pub status: InventoryCapabilityStatus,
    pub evidence: InventoryV2Evidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryV2Context {
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub max_tokens: RequiredNullable<u64>,
    pub evidence: InventoryV2Evidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryV2ToolUse {
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub supported: RequiredNullable<bool>,
    pub evidence: InventoryV2Evidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryV2Vision {
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub supported: RequiredNullable<bool>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub max_image_bytes: RequiredNullable<u64>,
    pub supported_mime_types: Vec<String>,
    pub evidence: InventoryV2Evidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryV2Embeddings {
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub supported: RequiredNullable<bool>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub dimensions: RequiredNullable<u64>,
    pub evidence: InventoryV2Evidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryV2ResourceEstimates {
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub minimum_memory_mb: RequiredNullable<u64>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub minimum_accelerator_memory_mb: RequiredNullable<u64>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub minimum_storage_bytes: RequiredNullable<u64>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub recommended_cpu_threads: RequiredNullable<u16>,
    pub evidence: InventoryV2Evidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryCompatibilityStatus {
    Compatible,
    Incompatible,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryV2Compatibility {
    pub status: InventoryCompatibilityStatus,
    pub supported_os: Vec<InventoryOperatingSystem>,
    pub supported_architectures: Vec<String>,
    pub required_accelerator_kinds: Vec<InventoryAcceleratorKind>,
    pub required_accelerator_apis: Vec<String>,
    pub evidence: InventoryV2Evidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryModelAvailability {
    Installed,
    Downloadable,
    Unavailable,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryV2Model {
    pub model_ref: String,
    pub runtime_id: String,
    pub display_name: String,
    pub family: Option<String>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub version: RequiredNullable<String>,
    pub availability: InventoryModelAvailability,
    pub size_bytes: Option<u64>,
    pub capabilities: Vec<InventoryV2Capability>,
    pub context: InventoryV2Context,
    pub tool_use: InventoryV2ToolUse,
    pub vision: InventoryV2Vision,
    pub embeddings: InventoryV2Embeddings,
    pub resource_estimates: InventoryV2ResourceEstimates,
    pub compatibility: InventoryV2Compatibility,
    pub evidence: InventoryV2Evidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryV2Privacy {
    pub contains_prompts: bool,
    pub contains_user_files: bool,
    pub contains_local_paths: bool,
    pub contains_credentials: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRuntimeInventoryV2 {
    pub schema_version: u16,
    pub generated_at_unix_ms: u64,
    pub device_ref: Option<String>,
    pub collection_context: InventoryV2CollectionContext,
    pub platform: InventoryV2Platform,
    pub hardware: InventoryV2Hardware,
    pub runtimes: Vec<InventoryV2Runtime>,
    pub models: Vec<InventoryV2Model>,
    pub privacy: InventoryV2Privacy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InventoryV2ProjectionError {
    InvalidShape,
    UnsupportedSchemaVersion,
    InvalidTimestamp,
    InvalidIdentifier,
    InvalidText,
    InvalidNumericValue,
    InvalidConsentContext,
    InvalidEvidence,
    TooManyAccelerators,
    TooManyRuntimes,
    TooManyModels,
    TooManyCapabilities,
    TooManyMimeTypes,
    InvalidMimeType,
    DuplicateMimeType,
    DuplicateCompatibilityValue,
    DuplicateRuntime,
    DuplicateModel,
    DuplicateCapability,
    UnknownRuntime,
    InvalidCompatibility,
    PrivacyViolation,
}

fn bounded_text(value: &str, min: usize, max: usize) -> bool {
    let length = value.chars().count();
    length >= min
        && length <= max
        && !value.chars().any(char::is_control)
        && (min == 0 || !value.trim().is_empty())
}

fn valid_identifier(value: &str, max: usize) -> bool {
    bounded_text(value, 1, max)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn validate_evidence(evidence: &InventoryV2Evidence) -> Result<(), InventoryV2ProjectionError> {
    if evidence
        .observed_at_unix_ms
        .0
        .is_some_and(|v| v == 0 || v > MAX_SAFE_JSON_INTEGER)
        || (evidence.source == InventoryEvidenceSource::Unknown
            && evidence.confidence != InventoryEvidenceConfidence::Unknown)
        || (evidence.observed_at_unix_ms.0.is_none()
            != (evidence.confidence == InventoryEvidenceConfidence::Unknown))
        || (evidence.confidence == InventoryEvidenceConfidence::Estimated
            && evidence.source != InventoryEvidenceSource::Estimate)
        || (evidence.source == InventoryEvidenceSource::Estimate
            && evidence.confidence != InventoryEvidenceConfidence::Estimated)
    {
        return Err(InventoryV2ProjectionError::InvalidEvidence);
    }
    Ok(())
}

fn validate_text_option(value: Option<&str>, max: usize) -> Result<(), InventoryV2ProjectionError> {
    if value.is_some_and(|text| !bounded_text(text, 0, max)) {
        return Err(InventoryV2ProjectionError::InvalidText);
    }
    Ok(())
}

impl ModelRuntimeInventoryV2 {
    /// Convert only after the shared Draft 2020-12 schema validator has accepted the value.
    /// This pass adds typed strictness, bounded projection and cross-field checks.
    pub fn from_schema_validated_value(value: &Value) -> Result<Self, InventoryV2ProjectionError> {
        let inventory: Self = serde_json::from_value(value.clone())
            .map_err(|_| InventoryV2ProjectionError::InvalidShape)?;
        inventory.validate_projection()?;
        Ok(inventory)
    }

    pub fn validate_projection(&self) -> Result<(), InventoryV2ProjectionError> {
        if self.schema_version != MODEL_RUNTIME_INVENTORY_V2_SCHEMA_VERSION {
            return Err(InventoryV2ProjectionError::UnsupportedSchemaVersion);
        }
        if self.generated_at_unix_ms == 0 || self.generated_at_unix_ms > MAX_SAFE_JSON_INTEGER {
            return Err(InventoryV2ProjectionError::InvalidTimestamp);
        }
        if self
            .device_ref
            .as_deref()
            .is_some_and(|v| !valid_identifier(v, 128))
            || !valid_identifier(&self.collection_context.policy_version, 128)
        {
            return Err(InventoryV2ProjectionError::InvalidIdentifier);
        }
        match self.collection_context.scope {
            InventoryCollectionScope::PersonalLocalOnly
                if self.collection_context.owner_consent
                    != InventoryOwnerConsent::NotRequiredLocalOnly
                    || self.collection_context.organisation_authorisation
                        != InventoryOrganisationAuthorisation::NotApplicable =>
            {
                return Err(InventoryV2ProjectionError::InvalidConsentContext)
            }
            InventoryCollectionScope::OrganisationEnrolled
                if self.collection_context.owner_consent
                    == InventoryOwnerConsent::NotRequiredLocalOnly
                    || self.collection_context.organisation_authorisation
                        == InventoryOrganisationAuthorisation::NotApplicable =>
            {
                return Err(InventoryV2ProjectionError::InvalidConsentContext)
            }
            _ => {}
        }
        validate_text_option(self.platform.os_version.as_deref(), 64)?;
        if !bounded_text(&self.platform.architecture, 1, 32) {
            return Err(InventoryV2ProjectionError::InvalidText);
        }
        validate_evidence(&self.platform.evidence)?;
        if self.hardware.cpu_logical_cores.0 == Some(0)
            || self.hardware.memory_total_mb.0 == Some(0)
            || self
                .hardware
                .memory_available_mb
                .0
                .is_some_and(|v| v > MAX_SAFE_JSON_INTEGER)
            || self
                .hardware
                .memory_total_mb
                .0
                .is_some_and(|v| v > MAX_SAFE_JSON_INTEGER)
            || self
                .hardware
                .storage_free_mb
                .is_some_and(|v| v > MAX_SAFE_JSON_INTEGER)
            || self
                .hardware
                .memory_total_mb
                .0
                .zip(self.hardware.memory_available_mb.0)
                .is_some_and(|(t, a)| a > t)
        {
            return Err(InventoryV2ProjectionError::InvalidNumericValue);
        }
        validate_evidence(&self.hardware.evidence)?;
        if self.hardware.accelerators.len() > MAX_ACCELERATORS {
            return Err(InventoryV2ProjectionError::TooManyAccelerators);
        }
        for accelerator in &self.hardware.accelerators {
            validate_text_option(accelerator.vendor.0.as_deref(), 64)?;
            validate_text_option(accelerator.device_family.as_deref(), 96)?;
            validate_text_option(accelerator.runtime_api.as_deref(), 64)?;
            if accelerator
                .memory_mb
                .is_some_and(|v| v > MAX_SAFE_JSON_INTEGER)
            {
                return Err(InventoryV2ProjectionError::InvalidNumericValue);
            }
            validate_evidence(&accelerator.evidence)?;
        }
        if self.runtimes.len() > MAX_RUNTIMES {
            return Err(InventoryV2ProjectionError::TooManyRuntimes);
        }
        let mut runtime_ids = HashSet::with_capacity(self.runtimes.len());
        for runtime in &self.runtimes {
            if !valid_identifier(&runtime.runtime_id, 96) {
                return Err(InventoryV2ProjectionError::InvalidIdentifier);
            }
            if !bounded_text(&runtime.provider, 1, 64) {
                return Err(InventoryV2ProjectionError::InvalidText);
            }
            validate_text_option(runtime.version.0.as_deref(), 64)?;
            if !runtime_ids.insert(runtime.runtime_id.as_str()) {
                return Err(InventoryV2ProjectionError::DuplicateRuntime);
            }
            validate_evidence(&runtime.evidence)?;
        }
        if self.models.len() > MAX_MODELS {
            return Err(InventoryV2ProjectionError::TooManyModels);
        }
        let mut model_refs = HashSet::with_capacity(self.models.len());
        for model in &self.models {
            if !bounded_text(&model.model_ref, 1, 160)
                || !valid_identifier(&model.runtime_id, 96)
                || !bounded_text(&model.display_name, 1, 160)
            {
                return Err(InventoryV2ProjectionError::InvalidText);
            }
            if !runtime_ids.contains(model.runtime_id.as_str()) {
                return Err(InventoryV2ProjectionError::UnknownRuntime);
            }
            if !model_refs.insert(model.model_ref.as_str()) {
                return Err(InventoryV2ProjectionError::DuplicateModel);
            }
            validate_text_option(model.family.as_deref(), 96)?;
            validate_text_option(model.version.0.as_deref(), 64)?;
            if model.size_bytes.is_some_and(|v| v > MAX_MODEL_SIZE_BYTES) {
                return Err(InventoryV2ProjectionError::InvalidNumericValue);
            }
            if model.capabilities.len() > MAX_CAPABILITIES {
                return Err(InventoryV2ProjectionError::TooManyCapabilities);
            }
            let mut capability_names = HashSet::with_capacity(model.capabilities.len());
            for capability in &model.capabilities {
                if !capability_names.insert(capability.name) {
                    return Err(InventoryV2ProjectionError::DuplicateCapability);
                }
                validate_evidence(&capability.evidence)?;
            }
            if model
                .context
                .max_tokens
                .0
                .is_some_and(|v| !(1..=10_000_000).contains(&v))
                || model
                    .vision
                    .max_image_bytes
                    .0
                    .is_some_and(|v| !(1..=MAX_IMAGE_BYTES).contains(&v))
                || model
                    .embeddings
                    .dimensions
                    .0
                    .is_some_and(|v| !(1..=1_048_576).contains(&v))
                || model
                    .resource_estimates
                    .minimum_memory_mb
                    .0
                    .is_some_and(|v| !(1..=16_777_216).contains(&v))
                || model
                    .resource_estimates
                    .minimum_accelerator_memory_mb
                    .0
                    .is_some_and(|v| !(1..=16_777_216).contains(&v))
                || model
                    .resource_estimates
                    .minimum_storage_bytes
                    .0
                    .is_some_and(|v| !(1..=MAX_MODEL_SIZE_BYTES).contains(&v))
                || model
                    .resource_estimates
                    .recommended_cpu_threads
                    .0
                    .is_some_and(|v| v == 0)
            {
                return Err(InventoryV2ProjectionError::InvalidNumericValue);
            }
            if model.vision.supported_mime_types.len() > MAX_MIME_TYPES {
                return Err(InventoryV2ProjectionError::TooManyMimeTypes);
            }
            let mut mime_types = HashSet::with_capacity(model.vision.supported_mime_types.len());
            for mime in &model.vision.supported_mime_types {
                if mime.len() > 64 {
                    return Err(InventoryV2ProjectionError::InvalidMimeType);
                }
                if !mime_types.insert(mime.as_str()) {
                    return Err(InventoryV2ProjectionError::DuplicateMimeType);
                }
                let mut parts = mime.split('/');
                let valid = parts.next().is_some_and(|v| {
                    !v.is_empty()
                        && v.len() <= 64
                        && v.bytes().all(|b| {
                            b.is_ascii_lowercase()
                                || b.is_ascii_digit()
                                || matches!(b, b'.' | b'+' | b'-')
                        })
                }) && parts.next().is_some_and(|v| {
                    !v.is_empty()
                        && v.len() <= 64
                        && v.bytes().all(|b| {
                            b.is_ascii_lowercase()
                                || b.is_ascii_digit()
                                || matches!(b, b'.' | b'+' | b'-')
                        })
                }) && parts.next().is_none();
                if !valid {
                    return Err(InventoryV2ProjectionError::InvalidMimeType);
                }
            }
            if model.compatibility.supported_os.len() > 5
                || model.compatibility.supported_architectures.len() > 16
                || model.compatibility.required_accelerator_kinds.len() > 8
                || model.compatibility.required_accelerator_apis.len() > 16
                || model
                    .compatibility
                    .supported_architectures
                    .iter()
                    .any(|v| !bounded_text(v, 1, 32))
                || model
                    .compatibility
                    .required_accelerator_apis
                    .iter()
                    .any(|v| !bounded_text(v, 1, 64))
            {
                return Err(InventoryV2ProjectionError::InvalidCompatibility);
            }
            let mut supported_os = HashSet::with_capacity(model.compatibility.supported_os.len());
            let mut supported_architectures =
                HashSet::with_capacity(model.compatibility.supported_architectures.len());
            let mut required_accelerator_kinds =
                HashSet::with_capacity(model.compatibility.required_accelerator_kinds.len());
            let mut required_accelerator_apis =
                HashSet::with_capacity(model.compatibility.required_accelerator_apis.len());
            if !model
                .compatibility
                .supported_os
                .iter()
                .all(|value| supported_os.insert(*value))
                || !model
                    .compatibility
                    .supported_architectures
                    .iter()
                    .all(|value| supported_architectures.insert(value.as_str()))
                || !model
                    .compatibility
                    .required_accelerator_kinds
                    .iter()
                    .all(|value| required_accelerator_kinds.insert(*value))
                || !model
                    .compatibility
                    .required_accelerator_apis
                    .iter()
                    .all(|value| required_accelerator_apis.insert(value.as_str()))
            {
                return Err(InventoryV2ProjectionError::DuplicateCompatibilityValue);
            }
            validate_evidence(&model.context.evidence)?;
            validate_evidence(&model.tool_use.evidence)?;
            validate_evidence(&model.vision.evidence)?;
            validate_evidence(&model.embeddings.evidence)?;
            validate_evidence(&model.resource_estimates.evidence)?;
            validate_evidence(&model.compatibility.evidence)?;
            validate_evidence(&model.evidence)?;
        }
        if self.privacy.contains_prompts
            || self.privacy.contains_user_files
            || self.privacy.contains_local_paths
            || self.privacy.contains_credentials
        {
            return Err(InventoryV2ProjectionError::PrivacyViolation);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn valid_inventory() -> Value {
        let evidence = json!({"source":"os_api","confidence":"verified","observed_at_unix_ms":1_800_000_000_000u64});
        json!({
            "schema_version":2,
            "generated_at_unix_ms":1_800_000_000_000u64,
            "collection_context":{"scope":"organisation_enrolled","owner_consent":"granted","organisation_authorisation":"authorised","policy_version":"policy-v2"},
            "platform":{"os":"linux","architecture":"x86_64","evidence":evidence},
            "hardware":{"cpu_logical_cores":8,"memory_total_mb":16384,"memory_available_mb":8192,"accelerators":[],"evidence":evidence},
            "runtimes":[{"runtime_id":"ollama.local","provider":"ollama","version":null,"availability":"available","network_scope":"loopback_only","evidence":evidence}],
            "models":[{
                "model_ref":"local/model:latest","runtime_id":"ollama.local","display_name":"Local model",
                "family":null,"version":null,"availability":"installed",
                "capabilities":[{"name":"chat","status":"supported","evidence":evidence}],
                "context":{"max_tokens":null,"evidence":evidence},
                "tool_use":{"supported":null,"evidence":evidence},
                "vision":{"supported":null,"max_image_bytes":null,"supported_mime_types":[],"evidence":evidence},
                "embeddings":{"supported":null,"dimensions":null,"evidence":evidence},
                "resource_estimates":{"minimum_memory_mb":null,"minimum_accelerator_memory_mb":null,"minimum_storage_bytes":null,"recommended_cpu_threads":null,"evidence":evidence},
                "compatibility":{"status":"unknown","supported_os":[],"supported_architectures":[],"required_accelerator_kinds":[],"required_accelerator_apis":[],"evidence":evidence},
                "evidence":evidence
            }],
            "privacy":{"contains_prompts":false,"contains_user_files":false,"contains_local_paths":false,"contains_credentials":false}
        })
    }

    #[test]
    fn projects_v2_inventory_and_preserves_unknown_states() {
        let inventory =
            ModelRuntimeInventoryV2::from_schema_validated_value(&valid_inventory()).unwrap();
        assert_eq!(inventory.schema_version, 2);
        assert_eq!(
            inventory.models[0].compatibility.status,
            InventoryCompatibilityStatus::Unknown
        );
        assert_eq!(inventory.models[0].context.max_tokens.0, None);
    }

    #[test]
    fn rejects_unknown_fields_and_missing_required_nullable_properties() {
        let mut value = valid_inventory();
        value["unexpected"] = json!(true);
        assert_eq!(
            ModelRuntimeInventoryV2::from_schema_validated_value(&value),
            Err(InventoryV2ProjectionError::InvalidShape)
        );
        let mut value = valid_inventory();
        value["hardware"]
            .as_object_mut()
            .unwrap()
            .remove("memory_available_mb");
        assert_eq!(
            ModelRuntimeInventoryV2::from_schema_validated_value(&value),
            Err(InventoryV2ProjectionError::InvalidShape)
        );
    }

    #[test]
    fn rejects_unknown_runtime_reference_and_privacy_violation() {
        let mut value = valid_inventory();
        value["models"][0]["runtime_id"] = json!("missing.runtime");
        assert_eq!(
            ModelRuntimeInventoryV2::from_schema_validated_value(&value),
            Err(InventoryV2ProjectionError::UnknownRuntime)
        );
        let mut value = valid_inventory();
        value["privacy"]["contains_prompts"] = json!(true);
        assert_eq!(
            ModelRuntimeInventoryV2::from_schema_validated_value(&value),
            Err(InventoryV2ProjectionError::PrivacyViolation)
        );
    }

    #[test]
    fn rejects_nested_collection_and_mime_bounds() {
        let mut value = valid_inventory();
        let runtime = value["runtimes"][0].clone();
        for _ in 0..16 {
            value["runtimes"]
                .as_array_mut()
                .unwrap()
                .push(runtime.clone());
        }
        assert_eq!(
            ModelRuntimeInventoryV2::from_schema_validated_value(&value),
            Err(InventoryV2ProjectionError::TooManyRuntimes)
        );

        let mut value = valid_inventory();
        value["models"][0]["vision"]["supported_mime_types"] = json!(["IMAGE/PNG"]);
        assert_eq!(
            ModelRuntimeInventoryV2::from_schema_validated_value(&value),
            Err(InventoryV2ProjectionError::InvalidMimeType)
        );

        let mut value = valid_inventory();
        value["models"][0]["context"]["max_tokens"] = json!(10_000_001);
        assert_eq!(
            ModelRuntimeInventoryV2::from_schema_validated_value(&value),
            Err(InventoryV2ProjectionError::InvalidNumericValue)
        );
    }

    #[test]
    fn rejects_duplicate_mime_and_compatibility_values() {
        let mut value = valid_inventory();
        value["models"][0]["vision"]["supported_mime_types"] = json!(["image/png", "image/png"]);
        assert_eq!(
            ModelRuntimeInventoryV2::from_schema_validated_value(&value),
            Err(InventoryV2ProjectionError::DuplicateMimeType)
        );

        let mut value = valid_inventory();
        value["models"][0]["vision"]["supported_mime_types"] =
            json!([format!("{}/b", "a".repeat(63))]);
        assert_eq!(
            ModelRuntimeInventoryV2::from_schema_validated_value(&value),
            Err(InventoryV2ProjectionError::InvalidMimeType)
        );

        let mut value = valid_inventory();
        value["models"][0]["compatibility"]["supported_os"] = json!(["linux", "linux"]);
        assert_eq!(
            ModelRuntimeInventoryV2::from_schema_validated_value(&value),
            Err(InventoryV2ProjectionError::DuplicateCompatibilityValue)
        );
    }

    #[test]
    fn rejects_duplicate_runtime_and_invalid_consent_context() {
        let mut value = valid_inventory();
        let duplicate = value["runtimes"][0].clone();
        value["runtimes"].as_array_mut().unwrap().push(duplicate);
        assert_eq!(
            ModelRuntimeInventoryV2::from_schema_validated_value(&value),
            Err(InventoryV2ProjectionError::DuplicateRuntime)
        );
        let mut value = valid_inventory();
        value["collection_context"]["owner_consent"] = json!("not_required_local_only");
        assert_eq!(
            ModelRuntimeInventoryV2::from_schema_validated_value(&value),
            Err(InventoryV2ProjectionError::InvalidConsentContext)
        );
    }
}
