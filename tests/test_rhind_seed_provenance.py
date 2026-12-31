"""Metadata-only regression for the Rhind 1927 source record; no OCR ingestion."""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
class RhindSeedProvenance(unittest.TestCase):
    def setUp(self):
        self.card = json.loads((ROOT / "codices/seeds/rhind-1927-ocr.json").read_text(encoding="utf-8"))
        self.index = (ROOT / "codices/README.md").read_text(encoding="utf-8")
        self.row = next(line for line in self.index.splitlines() if line.startswith("| Rhind Mathematical Papyrus"))

    def test_edition_matches_primary_title_page(self):
        for name in ("Arnold Buffum Chace", "Henry Parker Manning", "Raymond Clare Archibald"):
            self.assertIn(name, self.card["source"])
        self.assertNotIn("Peet", self.card["source"])
        self.assertIn("Chace", self.row)
        self.assertNotIn("Peet", self.row)

    def test_remote_identity_is_full_and_index_consistent(self):
        digest = self.card["sha256"]
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertEqual(digest, "914ad617e0fac06b675cfb651bd41ae5b897b80ffb4cbc68f20e5bd059e5b072")
        self.assertEqual(self.card["historical_sha256_prefix"], digest[:16])
        self.assertEqual(self.card["bytes"], 535229)
        self.assertIn(digest, self.row)
        self.assertTrue(self.card["remote_bytes_verified"])

    def test_holding_and_training_are_not_inferred(self):
        self.assertIs(self.card["local_holding_verified"], False)
        self.assertIs(self.card["training_admitted"], False)
        self.assertIn("historical", self.row)
        self.assertIn("no training admission", self.row)
        self.assertIn("not a current local-byte or training admission", self.card["gate_scope"])
        self.assertEqual(self.card["date_admitted"], "2026-11-19")

if __name__ == "__main__":
    unittest.main()
