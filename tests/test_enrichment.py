from __future__ import annotations

import unittest
from pathlib import Path

from patchrank.enrichment import load_epss, load_kev


ROOT = Path(__file__).resolve().parents[1]


class EnrichmentTests(unittest.TestCase):
    def test_load_kev(self) -> None:
        kev = load_kev(ROOT / "examples" / "kev.json")
        self.assertIn("CVE-2024-3094", kev)
        self.assertEqual(kev["CVE-2023-34362"].known_ransomware_campaign_use, "Known")

    def test_load_epss(self) -> None:
        epss = load_epss(ROOT / "examples" / "epss.json")
        self.assertAlmostEqual(epss["CVE-2024-3094"].epss or 0, 0.92)
        self.assertAlmostEqual(epss["CVE-2023-34362"].percentile or 0, 0.999)


if __name__ == "__main__":
    unittest.main()
