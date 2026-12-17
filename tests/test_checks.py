"""Unit tests for the checks engine and scoring.

Run from the project root:

    python3 -m unittest discover -s tests -v

The tests prove the two halves of the demo story:
  * every check fires on the intentionally misconfigured sample config
  * no check fires on the hardened ("clean") config
"""

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from collector import load_config, normalize  # noqa: E402
from checks import (  # noqa: E402
    check_nsg_internet_sensitive_ports,
    check_rbac_owner_at_subscription,
    run_all_checks,
)
from scoring import posture_score, risk_score, severity_counts  # noqa: E402

SAMPLE = PROJECT_ROOT / "sample_data" / "azure_sample.json"
CLEAN = PROJECT_ROOT / "sample_data" / "azure_clean.json"

EXPECTED_CHECK_IDS = {
    "AZ-STORAGE-001",
    "AZ-NETWORK-001",
    "AZ-IAM-001",
    "AZ-ENCRYPTION-001",
    "AZ-LOGGING-001",
    "AZ-NETWORK-002",
    "AZ-KEYVAULT-001",
    "AZ-IAM-002",
}


class TestSampleConfig(unittest.TestCase):
    """The misconfigured sample must trigger every check."""

    @classmethod
    def setUpClass(cls):
        cls.findings = run_all_checks(load_config(SAMPLE))

    def test_every_check_fires(self):
        fired = {f.check_id for f in self.findings}
        self.assertEqual(fired, EXPECTED_CHECK_IDS)

    def test_finding_count_and_severities(self):
        self.assertEqual(len(self.findings), 13)
        counts = severity_counts(self.findings)
        self.assertEqual(counts["Critical"], 2)   # SSH + RDP open to internet
        self.assertEqual(counts["High"], 6)
        self.assertEqual(counts["Medium"], 5)
        self.assertEqual(counts["Low"], 0)

    def test_findings_sorted_worst_first(self):
        self.assertEqual(self.findings[0].severity, "Critical")

    def test_every_finding_is_fully_populated(self):
        for finding in self.findings:
            self.assertTrue(finding.title)
            self.assertTrue(finding.resource)
            self.assertTrue(finding.evidence)
            self.assertIn("CIS", finding.cis_mapping)
            self.assertIn("NIST", finding.nist_mapping)
            self.assertTrue(finding.remediation)
            self.assertGreater(risk_score(finding), 0)

    def test_posture_score_is_low(self):
        self.assertLess(posture_score(self.findings), 25)


class TestCleanConfig(unittest.TestCase):
    """The hardened config must produce zero findings."""

    @classmethod
    def setUpClass(cls):
        cls.findings = run_all_checks(load_config(CLEAN))

    def test_no_findings(self):
        self.assertEqual(self.findings, [])

    def test_perfect_posture_score(self):
        self.assertEqual(posture_score(self.findings), 100)


class TestCheckEdgeCases(unittest.TestCase):
    """Targeted cases that the sample files alone do not cover."""

    def test_nsg_port_range_covering_ssh_fires(self):
        config = normalize({
            "network_security_groups": [{
                "name": "nsg-test",
                "rules": [{
                    "name": "allow-everything",
                    "direction": "Inbound",
                    "access": "Allow",
                    "source": "Internet",
                    "destination_port": "0-65535",
                }],
            }],
        })
        findings = check_nsg_internet_sensitive_ports(config)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "Critical")

    def test_nsg_https_open_to_internet_passes(self):
        config = normalize({
            "network_security_groups": [{
                "name": "nsg-test",
                "rules": [{
                    "name": "allow-https",
                    "direction": "Inbound",
                    "access": "Allow",
                    "source": "*",
                    "destination_port": "443",
                }],
            }],
        })
        self.assertEqual(check_nsg_internet_sensitive_ports(config), [])

    def test_group_owner_does_not_fire_but_user_owner_does(self):
        config = normalize({
            "role_assignments": [
                {"principal": "secops-admins", "principal_type": "Group",
                 "role": "Owner", "scope": "/subscriptions/abc"},
                {"principal": "admin@contoso.com", "principal_type": "User",
                 "role": "Owner", "scope": "/subscriptions/abc"},
                {"principal": "jdoe@contoso.com", "principal_type": "User",
                 "role": "Owner",
                 "scope": "/subscriptions/abc/resourceGroups/rg-prod"},
            ],
        })
        findings = check_rbac_owner_at_subscription(config)
        self.assertEqual(len(findings), 1)
        self.assertIn("admin@contoso.com", findings[0].resource)

    def test_empty_config_scans_clean(self):
        self.assertEqual(run_all_checks(normalize({})), [])


if __name__ == "__main__":
    unittest.main()
