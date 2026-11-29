//! Evidence-based Infrastructure Shield preflight evaluation.
//!
//! Requirements are supplied by a separately verified component manifest; this
//! module deliberately invents no hardware thresholds and performs no installation.
//! Missing host measurements produce Indeterminate, never an implicit pass.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostOsFamily {
    Windows,
    MacOs,
    Linux,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostCapability {
    NetworkInterfaceInventory,
    ReadOnlyFirewallStatus,
    SuricataSensor,
    ZeekSensor,
    MalcolmApi,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileResourceRequirements {
    pub minimum_cpu_cores: Option<u16>,
    pub minimum_memory_bytes: Option<u64>,
    pub minimum_free_storage_bytes: Option<u64>,
    pub minimum_network_interfaces: Option<u16>,
    pub minimum_network_throughput_bps: Option<u64>,
    pub supported_os: Vec<HostOsFamily>,
    pub required_capabilities: Vec<HostCapability>,
    /// Exact service identifiers that must not already be active on the host.
    pub forbidden_service_conflicts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedHostResources {
    pub cpu_cores: Option<u16>,
    pub memory_bytes: Option<u64>,
    pub free_storage_bytes: Option<u64>,
    pub network_interfaces: Option<u16>,
    pub network_throughput_bps: Option<u64>,
    pub os_family: Option<HostOsFamily>,
    /// None means capability inventory is unavailable; Some(empty) means none found.
    pub capabilities: Option<Vec<HostCapability>>,
    /// None means service-conflict inventory is unavailable; Some(empty) means none found.
    pub active_service_identifiers: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreflightResult {
    InvalidRequirements,
    InvalidObservation,
    Compatible,
    Incompatible,
    Indeterminate,
}

fn valid_service_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}

impl ProfileResourceRequirements {
    pub fn validate(&self) -> bool {
        self.minimum_cpu_cores.is_none_or(|value| value > 0)
            && self.minimum_memory_bytes.is_none_or(|value| value > 0)
            && self
                .minimum_free_storage_bytes
                .is_none_or(|value| value > 0)
            && self
                .minimum_network_interfaces
                .is_none_or(|value| value > 0)
            && self
                .minimum_network_throughput_bps
                .is_none_or(|value| value > 0)
            && self
                .forbidden_service_conflicts
                .iter()
                .all(|value| valid_service_identifier(value))
            && self
                .forbidden_service_conflicts
                .iter()
                .enumerate()
                .all(|(index, value)| {
                    !self.forbidden_service_conflicts[index + 1..].contains(value)
                })
            && self
                .supported_os
                .iter()
                .enumerate()
                .all(|(index, value)| !self.supported_os[index + 1..].contains(value))
            && self
                .required_capabilities
                .iter()
                .enumerate()
                .all(|(index, value)| !self.required_capabilities[index + 1..].contains(value))
    }

    /// Evaluate only facts that have been measured. Any known hard failure wins;
    /// otherwise one or more missing facts prevent a compatibility PASS.
    pub fn evaluate(&self, observed: &ObservedHostResources) -> PreflightResult {
        if !self.validate() {
            return PreflightResult::InvalidRequirements;
        }
        if observed
            .active_service_identifiers
            .as_ref()
            .is_some_and(|identifiers| {
                identifiers.len() > 256
                    || identifiers
                        .iter()
                        .any(|identifier| !valid_service_identifier(identifier))
            })
        {
            return PreflightResult::InvalidObservation;
        }
        let mut unknown = false;

        if let Some(minimum) = self.minimum_cpu_cores {
            match observed.cpu_cores {
                Some(actual) if actual < minimum => return PreflightResult::Incompatible,
                Some(_) => {}
                None => unknown = true,
            }
        }
        if let Some(minimum) = self.minimum_memory_bytes {
            match observed.memory_bytes {
                Some(actual) if actual < minimum => return PreflightResult::Incompatible,
                Some(_) => {}
                None => unknown = true,
            }
        }
        if let Some(minimum) = self.minimum_free_storage_bytes {
            match observed.free_storage_bytes {
                Some(actual) if actual < minimum => return PreflightResult::Incompatible,
                Some(_) => {}
                None => unknown = true,
            }
        }
        if let Some(minimum) = self.minimum_network_interfaces {
            match observed.network_interfaces {
                Some(actual) if actual < minimum => return PreflightResult::Incompatible,
                Some(_) => {}
                None => unknown = true,
            }
        }
        if let Some(minimum) = self.minimum_network_throughput_bps {
            match observed.network_throughput_bps {
                Some(actual) if actual < minimum => return PreflightResult::Incompatible,
                Some(_) => {}
                None => unknown = true,
            }
        }
        if !self.forbidden_service_conflicts.is_empty() {
            match observed.active_service_identifiers.as_ref() {
                Some(actual)
                    if self
                        .forbidden_service_conflicts
                        .iter()
                        .any(|required| actual.contains(required)) =>
                {
                    return PreflightResult::Incompatible;
                }
                Some(_) => {}
                None => unknown = true,
            }
        }
        if !self.supported_os.is_empty() {
            match observed.os_family {
                Some(actual) if self.supported_os.contains(&actual) => {}
                Some(_) => return PreflightResult::Incompatible,
                None => unknown = true,
            }
        }
        if !self.required_capabilities.is_empty() {
            match observed.capabilities.as_ref() {
                Some(actual)
                    if self
                        .required_capabilities
                        .iter()
                        .any(|required| !actual.contains(required)) =>
                {
                    return PreflightResult::Incompatible;
                }
                Some(_) => {}
                None => unknown = true,
            }
        }

        if unknown {
            PreflightResult::Indeterminate
        } else {
            PreflightResult::Compatible
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn requirements() -> ProfileResourceRequirements {
        ProfileResourceRequirements {
            minimum_cpu_cores: Some(4),
            minimum_memory_bytes: Some(8 * 1024 * 1024 * 1024),
            minimum_free_storage_bytes: Some(20 * 1024 * 1024 * 1024),
            minimum_network_interfaces: Some(1),
            minimum_network_throughput_bps: Some(100_000_000),
            supported_os: vec![HostOsFamily::Linux, HostOsFamily::Windows],
            required_capabilities: vec![HostCapability::ReadOnlyFirewallStatus],
            forbidden_service_conflicts: vec!["legacy_sensor".into()],
        }
    }

    fn observed() -> ObservedHostResources {
        ObservedHostResources {
            cpu_cores: Some(8),
            memory_bytes: Some(16 * 1024 * 1024 * 1024),
            free_storage_bytes: Some(100 * 1024 * 1024 * 1024),
            network_interfaces: Some(2),
            network_throughput_bps: Some(1_000_000_000),
            os_family: Some(HostOsFamily::Linux),
            capabilities: Some(vec![HostCapability::ReadOnlyFirewallStatus]),
            active_service_identifiers: Some(Vec::new()),
        }
    }

    #[test]
    fn invalid_or_ambiguous_manifest_requirements_fail_closed() {
        let mut invalid = requirements();
        invalid.minimum_cpu_cores = Some(0);
        assert_eq!(
            invalid.evaluate(&observed()),
            PreflightResult::InvalidRequirements
        );

        let mut duplicate = requirements();
        duplicate
            .required_capabilities
            .push(HostCapability::ReadOnlyFirewallStatus);
        assert_eq!(
            duplicate.evaluate(&observed()),
            PreflightResult::InvalidRequirements
        );

        let mut zero_memory = requirements();
        zero_memory.minimum_memory_bytes = Some(0);
        assert_eq!(
            zero_memory.evaluate(&observed()),
            PreflightResult::InvalidRequirements
        );
    }

    #[test]
    fn network_capacity_and_service_conflicts_are_checked_without_invented_defaults() {
        let mut host = observed();
        host.network_interfaces = Some(0);
        assert_eq!(
            requirements().evaluate(&host),
            PreflightResult::Incompatible
        );

        host.network_interfaces = Some(2);
        host.network_throughput_bps = Some(1);
        assert_eq!(
            requirements().evaluate(&host),
            PreflightResult::Incompatible
        );

        host.network_throughput_bps = Some(1_000_000_000);
        host.active_service_identifiers = Some(vec!["legacy_sensor".into()]);
        assert_eq!(
            requirements().evaluate(&host),
            PreflightResult::Incompatible
        );

        host.active_service_identifiers = None;
        assert_eq!(
            requirements().evaluate(&host),
            PreflightResult::Indeterminate
        );
    }

    #[test]
    fn invalid_network_requirements_and_duplicate_conflicts_fail_closed() {
        let mut invalid = requirements();
        invalid.minimum_network_interfaces = Some(0);
        assert_eq!(
            invalid.evaluate(&observed()),
            PreflightResult::InvalidRequirements
        );

        invalid = requirements();
        invalid
            .forbidden_service_conflicts
            .push("legacy_sensor".into());
        assert_eq!(
            invalid.evaluate(&observed()),
            PreflightResult::InvalidRequirements
        );
    }

    #[test]
    fn malformed_or_unbounded_service_inventory_fails_closed() {
        let mut host = observed();
        host.active_service_identifiers = Some(vec!["../unexpected".into()]);
        assert_eq!(
            requirements().evaluate(&host),
            PreflightResult::InvalidObservation
        );

        host.active_service_identifiers = Some(vec!["sensor".into(); 257]);
        assert_eq!(
            requirements().evaluate(&host),
            PreflightResult::InvalidObservation
        );
    }

    #[test]
    fn all_measured_requirements_must_pass_for_compatibility() {
        assert_eq!(
            requirements().evaluate(&observed()),
            PreflightResult::Compatible
        );
    }

    #[test]
    fn known_resource_or_os_shortfall_is_incompatible() {
        let mut host = observed();
        host.memory_bytes = Some(1024);
        assert_eq!(
            requirements().evaluate(&host),
            PreflightResult::Incompatible
        );
        host.memory_bytes = Some(16 * 1024 * 1024 * 1024);
        host.os_family = Some(HostOsFamily::MacOs);
        assert_eq!(
            requirements().evaluate(&host),
            PreflightResult::Incompatible
        );
    }

    #[test]
    fn missing_measurements_are_indeterminate_not_compatible() {
        let mut host = observed();
        host.memory_bytes = None;
        host.capabilities = None;
        assert_eq!(
            requirements().evaluate(&host),
            PreflightResult::Indeterminate
        );
    }

    #[test]
    fn known_missing_capability_is_incompatible_but_empty_requirements_need_no_probe() {
        let mut host = observed();
        host.capabilities = Some(Vec::new());
        assert_eq!(
            requirements().evaluate(&host),
            PreflightResult::Incompatible
        );

        let no_constraints = ProfileResourceRequirements {
            minimum_cpu_cores: None,
            minimum_memory_bytes: None,
            minimum_free_storage_bytes: None,
            minimum_network_interfaces: None,
            minimum_network_throughput_bps: None,
            supported_os: Vec::new(),
            required_capabilities: Vec::new(),
            forbidden_service_conflicts: Vec::new(),
        };
        assert_eq!(no_constraints.evaluate(&host), PreflightResult::Compatible);
    }

    #[test]
    fn known_failure_takes_precedence_over_other_unknown_measurements() {
        let mut host = observed();
        host.memory_bytes = None;
        host.cpu_cores = Some(1);
        assert_eq!(
            requirements().evaluate(&host),
            PreflightResult::Incompatible
        );
    }
}
