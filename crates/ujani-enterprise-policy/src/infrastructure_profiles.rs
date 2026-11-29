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
