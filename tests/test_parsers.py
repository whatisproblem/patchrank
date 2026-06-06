from __future__ import annotations

import unittest
from pathlib import Path

from patchrank.parsers import parse_input, parse_json


ROOT = Path(__file__).resolve().parents[1]


class ParserTests(unittest.TestCase):
    def test_parse_trivy(self) -> None:
        findings = parse_input(ROOT / "examples" / "trivy.json")
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].cve, "CVE-2024-3094")
        self.assertEqual(findings[0].package, "xz-utils")
        self.assertEqual(findings[0].cvss, 10.0)

    def test_parse_grype(self) -> None:
        findings = parse_input(ROOT / "examples" / "grype.json")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].cve, "CVE-2023-34362")
        self.assertEqual(findings[0].fixed_version, "2023.0.1")
        self.assertEqual(findings[0].cvss, 9.8)

    def test_parse_grype_with_null_fix(self) -> None:
        data = {
            "matches": [
                {
                    "vulnerability": {
                        "id": "CVE-2024-0001",
                        "severity": "High",
                        "fix": None,
                    },
                    "artifact": {
                        "name": "example-pkg",
                        "version": "1.0.0",
                    },
                }
            ]
        }
        findings = parse_json(data, "inline")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].cve, "CVE-2024-0001")
        self.assertEqual(findings[0].fixed_version, "")

    def test_parse_plain_text(self) -> None:
        findings = parse_input(ROOT / "examples" / "cves.txt")
        self.assertEqual([finding.cve for finding in findings], ["CVE-2024-3094", "CVE-2023-34362", "CVE-2022-0001"])


if __name__ == "__main__":
    unittest.main()
