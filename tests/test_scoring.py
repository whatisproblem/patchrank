from __future__ import annotations

import unittest

from patchrank.models import EpssEntry, KevEntry, VulnerabilityFinding
from patchrank.scoring import priority_for_score, rank_findings, score_finding


class ScoringTests(unittest.TestCase):
    def test_kev_and_epss_raise_priority(self) -> None:
        finding = VulnerabilityFinding(
            cve="CVE-2023-34362",
            package="moveit-transfer",
            severity="Critical",
            cvss=9.8,
            fixed_version="2023.0.1",
        )
        ranked = score_finding(
            finding,
            kev_entry=KevEntry(cve="CVE-2023-34362", known_ransomware_campaign_use="Known"),
            epss_entry=EpssEntry(cve="CVE-2023-34362", epss=0.97, percentile=0.999),
            internet_facing=True,
            asset_criticality=8,
        )
        self.assertEqual(ranked.priority, "patch-now")
        self.assertEqual(ranked.score, 100.0)
        self.assertIn("known exploited in CISA KEV", ranked.reasons)

    def test_rank_order(self) -> None:
        findings = [
            VulnerabilityFinding(cve="CVE-2022-0001", severity="Medium"),
            VulnerabilityFinding(cve="CVE-2024-3094", severity="Critical", cvss=10.0),
        ]
        ranked = rank_findings(
            findings,
            kev={"CVE-2024-3094": KevEntry(cve="CVE-2024-3094")},
            epss={"CVE-2024-3094": EpssEntry(cve="CVE-2024-3094", epss=0.92)},
        )
        self.assertEqual(ranked[0].finding.cve, "CVE-2024-3094")

    def test_kev_alone_is_urgent(self) -> None:
        ranked = score_finding(
            VulnerabilityFinding(cve="CVE-2024-3094"),
            kev_entry=KevEntry(cve="CVE-2024-3094"),
        )
        self.assertEqual(ranked.priority, "urgent")
        self.assertEqual(ranked.score, 60.0)

    def test_priority_bands(self) -> None:
        self.assertEqual(priority_for_score(80), "patch-now")
        self.assertEqual(priority_for_score(60), "urgent")
        self.assertEqual(priority_for_score(40), "soon")
        self.assertEqual(priority_for_score(39.9), "monitor")


if __name__ == "__main__":
    unittest.main()
