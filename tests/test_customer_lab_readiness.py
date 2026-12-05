import unittest
from scripts.customer_lab_readiness import REQUIRED_EVIDENCE, missing_lab_evidence, lab_ready

class CustomerLabReadinessTests(unittest.TestCase):
    def test_empty_evidence_blocks_customer_acceptance(self):
        self.assertFalse(lab_ready(set()))
        self.assertEqual(set(missing_lab_evidence(set())), REQUIRED_EVIDENCE)

    def test_all_required_customer_lab_evidence_is_required(self):
        self.assertTrue(lab_ready(set(REQUIRED_EVIDENCE)))

    def test_missing_control_plane_security_evidence_blocks_readiness(self):
        required_security_evidence = {
            "oidc_jwks_signature_rotation_and_revocation_tests",
            "authoritative_tenant_membership_ambiguity_tests",
            "protected_operator_key_custody_and_rotation_tests",
            "append_only_audit_chain_integrity_and_failure_tests",
            "external_anchor_idempotency_fork_and_rollback_tests",
            "consent_withdrawal_lease_revocation_tests",
        }
        evidence = set(REQUIRED_EVIDENCE) - required_security_evidence
        self.assertFalse(lab_ready(evidence))
        self.assertEqual(
            set(missing_lab_evidence(evidence)),
            required_security_evidence,
        )

    def test_missing_customer_signoff_blocks_readiness(self):
        evidence = set(REQUIRED_EVIDENCE) - {"customer_lab_signoff"}
        self.assertFalse(lab_ready(evidence))
        self.assertEqual(missing_lab_evidence(evidence), ["customer_lab_signoff"])

if __name__ == "__main__":
    unittest.main()
