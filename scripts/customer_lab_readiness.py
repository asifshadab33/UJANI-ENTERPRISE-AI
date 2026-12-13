"""Fail-closed customer-hosted Enterprise acceptance evidence checklist."""
import re

REQUIRED_EVIDENCE = {
    "customer_controlled_deployment",
    "customer_oidc_jwks_conformance",
    "authoritative_tenant_membership",
    "postgres_tenant_isolation",
    "transaction_cancellation_rollback",
    "durable_audit_chain",
    "external_monotonic_anchor",
    "protected_key_custody",
    "key_rotation_revocation_recovery",
    "dual_consent_enforcement",
    "authenticated_device_telemetry",
    "authenticated_lease_lifecycle",
    "tls_and_secret_rotation",
    "database_backup_restore_drill",
    "monitoring_alerting",
    "incident_response_drill",
    "cross_platform_ci",
    "independent_security_review",
    "customer_lab_signoff",
    # Explicit acceptance controls contributed by the identity/rollback review:
    "secure_http_session_csrf_origin_headers",
    "connection_pool_tenant_context_cleanup",
    "consent_withdrawal_lease_revocation",
    "operational_rollback_recovery",
    "resource_admission_owner_opt_out",
    "device_identity_revocation",
}

_VERIFICATION_METHODS = {
    "automated_test",
    "independent_review",
    "customer_signoff",
    "provider_attestation",
    "operator_observation",
}
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MANIFEST_FIELDS = {"schema_version", "environment_id", "evidence"}
_EVIDENCE_FIELDS = {
    "control_id", "status", "evidence_ref", "sha256",
    "observed_at_unix_ms", "expires_at_unix_ms", "verified_by",
    "verification_method",
}
_IDENTIFIER = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def missing_lab_evidence(evidence: set[str]) -> list[str]:
    """Return required control IDs absent from the supplied evidence set."""
    return sorted(REQUIRED_EVIDENCE - evidence)


def lab_ready(evidence: set[str]) -> bool:
    """Legacy set-only gate: labels alone can never establish operational readiness."""
    del evidence
    return False


def validate_evidence_manifest(manifest: dict, now_unix_ms: int) -> list[str]:
    """Validate evidence manifest completeness, provenance metadata and freshness.

    This checks structure and consistency only. It does not cryptographically
    authenticate the evidence owner or verify referenced artifacts; that must
    be performed by the independent reviewer/customer acceptance process.
    """
    if type(now_unix_ms) is not int or now_unix_ms <= 0:
        return ["now_unix_ms must be a positive integer"]

    errors = []
    if not isinstance(manifest, dict) or type(manifest.get("schema_version")) is not int or manifest.get("schema_version") != 1:
        return ["manifest.schema_version must be 1"]
    unknown_manifest_fields = set(manifest) - _MANIFEST_FIELDS
    if unknown_manifest_fields:
        return [
            "manifest contains unknown fields: " + ", ".join(sorted(unknown_manifest_fields))
        ]

    environment_id = manifest.get("environment_id")
    if not isinstance(environment_id, str) or not _IDENTIFIER.fullmatch(environment_id):
        errors.append("manifest.environment_id is invalid")

    records = manifest.get("evidence")
    if not isinstance(records, list):
        return sorted(errors + ["manifest.evidence must be an array"])
    if len(records) > len(REQUIRED_EVIDENCE):
        return sorted(errors + [
            f"manifest.evidence exceeds the maximum of {len(REQUIRED_EVIDENCE)} records"
        ])

    verified = set()
    seen = set()
    for index, record in enumerate(records):
        prefix = f"evidence[{index}]"
        if not isinstance(record, dict):
            errors.append(f"{prefix} must be an object")
            continue
        unknown_record_fields = set(record) - _EVIDENCE_FIELDS
        if unknown_record_fields:
            errors.append(
                f"{prefix} contains unknown fields: " + ", ".join(sorted(unknown_record_fields))
            )
            continue

        control_id = record.get("control_id")
        if not isinstance(control_id, str) or control_id not in REQUIRED_EVIDENCE:
            errors.append(f"{prefix}.control_id is unknown")
            continue
        if control_id in seen:
            errors.append(f"{prefix}.control_id is duplicated: {control_id}")
            continue
        seen.add(control_id)

        if record.get("status") != "verified":
            errors.append(f"{control_id} is not verified")
            continue

        reference = record.get("evidence_ref")
        if not isinstance(reference, str) or not reference or len(reference) > 512 or any(ord(c) < 33 for c in reference):
            errors.append(f"{control_id}.evidence_ref is invalid")
        digest = record.get("sha256")
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            errors.append(f"{control_id}.sha256 must be a lowercase SHA-256 digest")

        observed = record.get("observed_at_unix_ms")
        expires = record.get("expires_at_unix_ms")
        if type(observed) is not int or observed <= 0 or observed > now_unix_ms:
            errors.append(f"{control_id}.observed_at_unix_ms is invalid or in the future")
        if type(expires) is not int or type(observed) is not int or expires <= max(now_unix_ms, observed):
            errors.append(f"{control_id}.expires_at_unix_ms is expired or invalid")

        verifier = record.get("verified_by")
        if not isinstance(verifier, str) or not _IDENTIFIER.fullmatch(verifier):
            errors.append(f"{control_id}.verified_by is invalid")
        method = record.get("verification_method")
        if not isinstance(method, str) or method not in _VERIFICATION_METHODS:
            errors.append(f"{control_id}.verification_method is unsupported")

        if (
            isinstance(reference, str) and reference and len(reference) <= 512
            and isinstance(digest, str) and _SHA256.fullmatch(digest)
            and type(observed) is int and 0 < observed <= now_unix_ms
            and type(expires) is int and expires > max(now_unix_ms, observed)
            and isinstance(verifier, str) and _IDENTIFIER.fullmatch(verifier)
            and isinstance(method, str) and method in _VERIFICATION_METHODS
        ):
            verified.add(control_id)

    errors.extend(f"missing verified evidence: {control_id}" for control_id in sorted(REQUIRED_EVIDENCE - verified))
    return sorted(set(errors))


def operational_evidence_ready(manifest: dict, now_unix_ms: int, artifact_verifier=None) -> bool:
    """Require both a complete manifest and an injected trusted artifact verifier.

    The verifier must authenticate the referenced artifact, validate its digest,
    signer/issuer and environment scope. Without that trusted verifier this gate
    always fails closed.
    """
    if not callable(artifact_verifier):
        return False
    if validate_evidence_manifest(manifest, now_unix_ms):
        return False
    try:
        return all(artifact_verifier(record) is True for record in manifest["evidence"])
    except Exception:
        return False
