"""Review 3.5.0 save compatibility without opening user settings or changing a manifest."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from tools.check_rollback_windows import MANIFEST, main


class RollbackWindowTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.output = Path(tmp.name) / "output"
        self.output.mkdir()

    def write(self, base, calls):
        path = base / "rag" / "chromadb" / MANIFEST
        path.parent.mkdir(parents=True)
        assets = [{"asset_type": "spl_query_library", "attributes": {
            "spl_query": query, "earliest": start, "latest": "now",
        }} for query, start in calls]
        path.write_text(json.dumps({"assets": assets}), encoding="utf-8")
        return path

    def check(self, *locations):
        output = io.StringIO()
        with redirect_stdout(output):
            code = main(locations)
        self.assertNotIn("private", output.getvalue())
        return code, output.getvalue()

    def test_same_query_different_windows_in_one_library(self):
        path = self.write(self.output / "scopes" / "private", [
            ("index=private | stats count", "-7d"), ("index=private  | stats count", "-24h"),
        ])
        original = path.read_bytes()
        code, result = self.check(self.output, path)
        self.assertEqual(code, 1)
        self.assertIn("Repeated queries 1", result)
        self.assertEqual(path.read_bytes(), original)

    def test_identities_are_separate_across_workspaces(self):
        self.write(self.output, [("index=private", "-7d")])
        self.write(self.output / "scopes" / "other", [("index=private", "-1h")])
        code, result = self.check(self.output)
        self.assertEqual(code, 0)
        self.assertIn("Checked 2 libraries", result)

    def test_no_manifest_legacy_or_corrupt_entries_are_inconclusive(self):
        self.assertEqual(self.check(self.output)[0], 2)
        path = self.write(self.output, [("", "-1d")])
        self.assertEqual(self.check(path)[0], 2)
        path.write_text('{"private"', encoding="utf-8")
        self.assertEqual(self.check(path)[0], 2)
