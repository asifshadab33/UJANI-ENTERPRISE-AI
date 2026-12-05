"""Fail-closed customer-hosted Enterprise acceptance evidence checklist."""
REQUIRED_EVIDENCE = {
    "customer_controlled_deployment",
    "tenant_isolation_negative_tests",
    "device_identity_and_revocation_tests",
    "authenticated_lease_expiry_tests",
    "database_backup_restore_drill",
    "tls_and_secret_rotation_tests",
    "operator_access_audit",
    "resource_admission_and_opt_out_tests",
    "customer_lab_signoff",
    # Identity and authorization evidence
    "oidc_jwks_signature_rotation_and_revocation_tests",
    "authoritative_tenant_membership_ambiguity_tests",
    "http_cookie_csrf_origin_and_security_header_tests",
    "connection_pool_tenant_context_cleanup_tests",
    # Key custody, audit and anti-rollback evidence
    "protected_operator_key_custody_and_rotation_tests",
    "append_only_audit_chain_integrity_and_failure_tests",
    "external_anchor_idempotency_fork_and_rollback_tests",
    # Consent lifecycle and operations evidence
    "consent_withdrawal_lease_revocation_tests",
    "monitoring_alerting_and_incident_drill",
    "operational_rollback_recovery_drill",
}

def missing_lab_evidence(evidence: set[str]) -> list[str]:
    return sorted(REQUIRED_EVIDENCE - evidence)

def lab_ready(evidence: set[str]) -> bool:
    return not missing_lab_evidence(evidence)
