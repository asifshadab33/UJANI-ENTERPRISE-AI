//! Declarative Infrastructure Shield profile catalogue.
//!
//! These profiles describe optional integration selections only. They do not install,
//! configure, start or modify firewalls, sensors, endpoint products or Malcolm.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InfrastructureProfile {
    FirewallOnly,
    Lightweight,
    FullMonitoring,
    MalcolmIntegrated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileComponent {
    CoreControlPlane,
    ReadOnlyFirewallAdapter,
    HostHealthAdapter,
    SuricataAdapter,
    ZeekAdapter,
    LoggingAnalysisAdapter,
    MalcolmHealthAndDeepLinks,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileDefinition {
    pub profile: InfrastructureProfile,
    pub components: &'static [ProfileComponent],
    pub requires_explicit_admin_selection: bool,
    pub performs_privileged_changes: bool,
}

const FIREWALL_ONLY: &[ProfileComponent] = &[
    ProfileComponent::CoreControlPlane,
    ProfileComponent::ReadOnlyFirewallAdapter,
];

const LIGHTWEIGHT: &[ProfileComponent] = &[
    ProfileComponent::CoreControlPlane,
    ProfileComponent::HostHealthAdapter,
];

const FULL_MONITORING: &[ProfileComponent] = &[
    ProfileComponent::CoreControlPlane,
    ProfileComponent::HostHealthAdapter,
    ProfileComponent::SuricataAdapter,
    ProfileComponent::ZeekAdapter,
    ProfileComponent::LoggingAnalysisAdapter,
];

const MALCOLM_INTEGRATED: &[ProfileComponent] = &[
    ProfileComponent::CoreControlPlane,
    ProfileComponent::HostHealthAdapter,
    ProfileComponent::MalcolmHealthAndDeepLinks,
];

pub const PROFILE_DEFINITIONS: [ProfileDefinition; 4] = [
    ProfileDefinition {
        profile: InfrastructureProfile::FirewallOnly,
        components: FIREWALL_ONLY,
        requires_explicit_admin_selection: true,
        performs_privileged_changes: false,
    },
    ProfileDefinition {
        profile: InfrastructureProfile::Lightweight,
        components: LIGHTWEIGHT,
        requires_explicit_admin_selection: true,
        performs_privileged_changes: false,
    },
    ProfileDefinition {
        profile: InfrastructureProfile::FullMonitoring,
        components: FULL_MONITORING,
        requires_explicit_admin_selection: true,
        performs_privileged_changes: false,
    },
    ProfileDefinition {
        profile: InfrastructureProfile::MalcolmIntegrated,
        components: MALCOLM_INTEGRATED,
        requires_explicit_admin_selection: true,
        performs_privileged_changes: false,
    },
];

/// Provenance fields required before a profile component can be presented as
/// installable. This is a manifest shape/validator only; it does not verify a
/// signature, fetch an artifact, assert a licence, or install a component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentProvenance {
    pub component: ProfileComponent,
    pub source_uri: String,
    pub version: String,
    /// SPDX licence expression supplied by the upstream component manifest.
    pub spdx_license: String,
    /// SHA-256 of the exact upstream artifact selected for this profile.
    pub artifact_sha256: String,
    /// Party responsible for support of this component; not necessarily UJANI.
    pub support_owner: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentProvenanceError {
    InvalidSource,
    InvalidVersion,
    InvalidLicense,
    InvalidArtifactDigest,
    InvalidSupportOwner,
}

/// Check the bounded HTTPS source shape without claiming URI canonicalization,
/// DNS safety, signature verification or artifact authenticity.
fn has_nonempty_https_authority(value: &str) -> bool {
    let Some(remainder) = value.strip_prefix("https://") else {
        return false;
    };
    let authority = remainder.split(['/', '?', '#']).next().unwrap_or_default();
    !authority.is_empty()
        && !authority.starts_with('.')
        && !authority.starts_with(':')
        && !authority.ends_with('.')
        && !authority.contains("..")
        && !authority.contains('@')
        && !authority.contains('\\')
        && !authority.chars().any(char::is_whitespace)
        && authority
            .chars()
            .any(|character| character.is_ascii_alphanumeric())
}

impl ComponentProvenance {
    pub fn validate(&self) -> Result<(), ComponentProvenanceError> {
        if !has_nonempty_https_authority(&self.source_uri)
            || self.source_uri.len() > 2048
            || self.source_uri.chars().any(char::is_control)
        {
            return Err(ComponentProvenanceError::InvalidSource);
        }
        if self.version.is_empty()
            || self.version.len() > 64
            || self.version.chars().any(char::is_control)
        {
            return Err(ComponentProvenanceError::InvalidVersion);
        }
        if self.spdx_license.is_empty()
            || self.spdx_license.len() > 128
            || self.spdx_license.chars().any(char::is_control)
        {
            return Err(ComponentProvenanceError::InvalidLicense);
        }
        if self.artifact_sha256.len() != 64
            || !self
                .artifact_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(ComponentProvenanceError::InvalidArtifactDigest);
        }
        if self.support_owner.is_empty()
            || self.support_owner.len() > 128
            || self.support_owner.chars().any(char::is_control)
        {
            return Err(ComponentProvenanceError::InvalidSupportOwner);
        }
        Ok(())
    }
}

pub fn profile_definition(profile: InfrastructureProfile) -> &'static ProfileDefinition {
    match profile {
        InfrastructureProfile::FirewallOnly => &PROFILE_DEFINITIONS[0],
        InfrastructureProfile::Lightweight => &PROFILE_DEFINITIONS[1],
        InfrastructureProfile::FullMonitoring => &PROFILE_DEFINITIONS[2],
        InfrastructureProfile::MalcolmIntegrated => &PROFILE_DEFINITIONS[3],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn component_provenance_requires_source_version_license_digest_and_owner() {
        let manifest = ComponentProvenance {
            component: ProfileComponent::SuricataAdapter,
            source_uri: "https://upstream.example/releases/suricata.tar.gz".into(),
            version: "7.0.0".into(),
            spdx_license: "GPL-2.0-only".into(),
            artifact_sha256: "a".repeat(64),
            support_owner: "upstream-project".into(),
        };
        assert!(manifest.validate().is_ok());

        let mut invalid = manifest.clone();
        invalid.source_uri = "http://insecure.example/artifact".into();
        assert_eq!(
            invalid.validate(),
            Err(ComponentProvenanceError::InvalidSource)
        );

        for invalid_source in [
            "https://",
            "https:///artifact",
            "https://:443/artifact",
            "https://user@upstream.example/artifact",
            "https://bad host/artifact",
            "https://../artifact",
        ] {
            let mut invalid = manifest.clone();
            invalid.source_uri = invalid_source.into();
            assert_eq!(
                invalid.validate(),
                Err(ComponentProvenanceError::InvalidSource),
                "malformed HTTPS source must be rejected: {invalid_source:?}"
            );
        }

        let mut invalid = manifest.clone();
        invalid.artifact_sha256 = "not-a-digest".into();
        assert_eq!(
            invalid.validate(),
            Err(ComponentProvenanceError::InvalidArtifactDigest)
        );

        let mut invalid = manifest.clone();
        invalid.spdx_license.clear();
        assert_eq!(
            invalid.validate(),
            Err(ComponentProvenanceError::InvalidLicense)
        );

        let mut invalid = manifest;
        invalid.support_owner = "owner\\nforged".into();
        assert_eq!(
            invalid.validate(),
            Err(ComponentProvenanceError::InvalidSupportOwner)
        );
    }

    #[test]
    fn every_profile_is_explicit_and_non_privileged() {
        for definition in PROFILE_DEFINITIONS {
            assert!(definition.requires_explicit_admin_selection);
            assert!(!definition.performs_privileged_changes);
            assert!(definition
                .components
                .contains(&ProfileComponent::CoreControlPlane));
        }
    }

    #[test]
    fn firewall_profile_is_read_only_and_does_not_enable_sensors() {
        let definition = profile_definition(InfrastructureProfile::FirewallOnly);
        assert!(definition
            .components
            .contains(&ProfileComponent::ReadOnlyFirewallAdapter));
        assert!(!definition
            .components
            .contains(&ProfileComponent::SuricataAdapter));
        assert!(!definition
            .components
            .contains(&ProfileComponent::ZeekAdapter));
    }

    #[test]
    fn lightweight_profile_keeps_optional_sensors_out() {
        let definition = profile_definition(InfrastructureProfile::Lightweight);
        assert_eq!(definition.components.len(), 2);
        assert!(!definition
            .components
            .contains(&ProfileComponent::LoggingAnalysisAdapter));
    }

    #[test]
    fn malcolm_profile_integrates_upstream_instead_of_reimplementing_pipeline() {
        let definition = profile_definition(InfrastructureProfile::MalcolmIntegrated);
        assert!(definition
            .components
            .contains(&ProfileComponent::MalcolmHealthAndDeepLinks));
        assert!(!definition
            .components
            .contains(&ProfileComponent::SuricataAdapter));
        assert!(!definition
            .components
            .contains(&ProfileComponent::ZeekAdapter));
    }
}
