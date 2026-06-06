from __future__ import annotations

import json
import unittest
from pathlib import Path

from patchrank.cli import main


ROOT = Path(__file__).resolve().parents[1]


class CliTests(unittest.TestCase):
    def test_json_output_file(self) -> None:
        output = ROOT / "tmp-test-output.json"
        try:
            code = main(
                [
                    "rank",
                    str(ROOT / "examples" / "trivy.json"),
                    "--kev",
                    str(ROOT / "examples" / "kev.json"),
                    "--epss",
                    str(ROOT / "examples" / "epss.json"),
                    "--format",
                    "json",
                    "--output",
                    str(output),
                ]
            )
            self.assertEqual(code, 0)
            data = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(data[0]["cve"], "CVE-2024-3094")
            self.assertEqual(data[0]["priority"], "patch-now")
        finally:
            if output.exists():
                output.unlink()


if __name__ == "__main__":
    unittest.main()
