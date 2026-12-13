import unittest

from scripts.customer_lab_readiness import (
    REQUIRED_EVIDENCE,
    lab_ready,
    missing_lab_evidence,
    operational_evidence_ready,
    validate_evidence_manifest,
)


class CustomerLabReadinessTests(unittest.TestCase):
    NOW = 2_000_000

    def manifest(self):
        return {
            "schema_version": 1,
            "environment_id": "customer-lab-01",
            "evidence": [
                {
                    "control_id": control_id,
                    "status": "verified",
                    "evidence_ref": f"artifact://customer-lab/{control_id}",
                    "sha256": "a" * 64,
                    "observed_at_unix_ms": self.NOW - 1_000,
                    "expires_at_unix_ms": self.NOW + 60_000,
                    "verified_by": "reviewer-01",
                    "verification_method": "automated_test",
                }
                for control_id in sorted(REQUIRED_EVIDENCE)
            ],
        }

    def test_empty_evidence_blocks_customer_acceptance(self):
        self.assertFalse(lab_ready(set()))
        self.assertEqual(set(missing_lab_evidence(set())), REQUIRED_EVIDENCE)

    def test_all_required_customer_lab_evidence_is_required(self):
        self.assertFalse(lab_ready(set(REQUIRED_EVIDENCE)), "a set of labels is not operational evidence")

    def test_missing_customer_signoff_blocks_readiness(self):
        evidence = set(REQUIRED_EVIDENCE) - {"customer_lab_signoff"}
        self.assertFalse(lab_ready(evidence))
        self.assertEqual(missing_lab_evidence(evidence), ["customer_lab_signoff"])

    def test_complete_fresh_manifest_passes_structural_validation(self):
        manifest = self.manifest()
        self.assertEqual(validate_evidence_manifest(manifest, self.NOW), [])
        self.assertFalse(operational_evidence_ready(manifest, self.NOW), "no verifier means fail closed")
        self.assertTrue(operational_evidence_ready(manifest, self.NOW, lambda _record: True))
        self.assertFalse(operational_evidence_ready(manifest, self.NOW, lambda _record: False))
        self.assertFalse(operational_evidence_ready(manifest, self.NOW, lambda _record: "verified"))
        self.assertFalse(operational_evidence_ready(manifest, self.NOW, lambda _record: 1 / 0))

    def test_invalid_validation_clock_fails_closed_without_raising(self):
        manifest = self.manifest()
        for invalid_now in (None, 0, -1, True, "2000000", 2_000_000.0):
            with self.subTest(now_unix_ms=invalid_now):
                self.assertTrue(validate_evidence_manifest(manifest, invalid_now))
                self.assertFalse(
                    operational_evidence_ready(manifest, invalid_now, lambda _record: True)
                )

    def test_stale_or_unverified_evidence_blocks_readiness(self):
        manifest = self.manifest()
        manifest["evidence"][0]["expires_at_unix_ms"] = self.NOW
        manifest["evidence"][1]["status"] = "not_verified"
        errors = validate_evidence_manifest(manifest, self.NOW)
        self.assertTrue(any("expired or invalid" in error for error in errors))
        self.assertTrue(any("is not verified" in error for error in errors))
        self.assertFalse(operational_evidence_ready(manifest, self.NOW, lambda _record: True))

    def test_evidence_manifest_record_count_is_bounded_before_verification(self):
        manifest = self.manifest()
        manifest["evidence"].extend([dict(manifest["evidence"][0])] * 2)
        calls = []
        errors = validate_evidence_manifest(manifest, self.NOW)
        self.assertTrue(any("exceeds the maximum" in error for error in errors))
        self.assertFalse(
            operational_evidence_ready(
                manifest,
                self.NOW,
                lambda record: calls.append(record) or True,
            )
        )
        self.assertEqual(calls, [], "oversized manifests must be rejected before artifact verification")

    def test_duplicate_controls_and_malformed_digests_are_rejected(self):
        manifest = self.manifest()
        duplicate = dict(manifest["evidence"][0])
        duplicate["sha256"] = "not-a-digest"
        manifest["evidence"].pop()
        manifest["evidence"].append(duplicate)
        errors = validate_evidence_manifest(manifest, self.NOW)
        self.assertTrue(any("duplicated" in error for error in errors))
        self.assertFalse(operational_evidence_ready(manifest, self.NOW))

    def test_future_observation_and_unknown_controls_are_rejected(self):
        manifest = self.manifest()
        manifest["evidence"][0]["observed_at_unix_ms"] = self.NOW + 1
        manifest["evidence"][1] = {"control_id": "made_up", "status": "verified"}
        errors = validate_evidence_manifest(manifest, self.NOW)
        self.assertTrue(any("in the future" in error for error in errors))
        self.assertTrue(any("is unknown" in error for error in errors))

    def test_unknown_manifest_fields_fail_closed_before_artifact_verification(self):
        manifest = self.manifest()
        manifest["unreviewed_metadata"] = {"secret": "must-not-be-forwarded"}
        calls = []
        errors = validate_evidence_manifest(manifest, self.NOW)
        self.assertTrue(any("manifest contains unknown fields" in error for error in errors))
        self.assertFalse(
            operational_evidence_ready(
                manifest,
                self.NOW,
                lambda record: calls.append(record) or True,
            )
        )
        self.assertEqual(calls, [], "unknown manifest fields must be rejected before artifact verification")

    def test_unknown_evidence_fields_fail_closed_before_artifact_verification(self):
        manifest = self.manifest()
        manifest["evidence"][0]["unreviewed_metadata"] = "unexpected"
        calls = []
        errors = validate_evidence_manifest(manifest, self.NOW)
        self.assertTrue(any("contains unknown fields" in error for error in errors))
        self.assertFalse(
            operational_evidence_ready(
                manifest,
                self.NOW,
                lambda record: calls.append(record) or True,
            )
        )
        self.assertEqual(calls, [], "unknown evidence fields must be rejected before artifact verification")

    def test_manifest_schema_and_environment_are_required(self):
        self.assertFalse(operational_evidence_ready({}, self.NOW))
        manifest = self.manifest()
        manifest["environment_id"] = "../../wrong"
        self.assertTrue(any("environment_id is invalid" in error for error in validate_evidence_manifest(manifest, self.NOW)))

    def test_artifact_verifier_runs_once_per_control_only_after_manifest_validation(self):
        manifest = self.manifest()
        verified = []

        def verifier(record):
            verified.append(record["control_id"])
            return True

        self.assertTrue(operational_evidence_ready(manifest, self.NOW, verifier))
        self.assertEqual(len(verified), len(REQUIRED_EVIDENCE))
        self.assertEqual(set(verified), REQUIRED_EVIDENCE)

        malformed = self.manifest()
        malformed["evidence"][0]["sha256"] = "invalid"
        calls = []
        self.assertFalse(operational_evidence_ready(
            malformed, self.NOW, lambda record: calls.append(record) or True
        ))
        self.assertEqual(calls, [], "invalid manifests must be rejected before artifact verification")

    def test_identity_session_pool_consent_and_rollback_controls_are_mandatory(self):
        required_controls = {
            "secure_http_session_csrf_origin_headers",
            "connection_pool_tenant_context_cleanup",
            "consent_withdrawal_lease_revocation",
            "operational_rollback_recovery",
            "resource_admission_owner_opt_out",
            "device_identity_revocation",
        }
        self.assertTrue(required_controls.issubset(REQUIRED_EVIDENCE))
        for control_id in required_controls:
            manifest = self.manifest()
            manifest["evidence"] = [
                record for record in manifest["evidence"]
                if record["control_id"] != control_id
            ]
            errors = validate_evidence_manifest(manifest, self.NOW)
            self.assertIn(f"missing verified evidence: {control_id}", errors)
            self.assertFalse(operational_evidence_ready(manifest, self.NOW, lambda _record: True))


if __name__ == "__main__":
    unittest.main()
