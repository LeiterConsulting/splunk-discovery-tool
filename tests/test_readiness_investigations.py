"""Offline contract checks for the removable Advisor's investigation guides."""

import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from spl.spl_utils import split_spl_pipeline, validate_spl_against_environment


class ReadinessInvestigations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = ROOT / "plugins/m26_14_advisor/plugin.json"
        cls.packs = json.loads(path.read_text(encoding="utf-8"))["packs"]

    def test_all_checks_have_distinct_investigations(self):
        self.assertEqual(len(self.packs), 8)
        for key in ("id", "title"):
            self.assertEqual(len({p[key] for p in self.packs}), 8)
        self.assertEqual(len({p["investigation"]["question"] for p in self.packs}), 8)
        self.assertEqual(len({p["verification"]["query"] for p in self.packs}), 8)
        for pack in self.packs:
            with self.subTest(pack=pack["id"]):
                guide, cross = pack["investigation"], pack["verification"]
                for key in ("requirements", "remediation", "verify"):
                    steps = guide[key]
                    self.assertIsInstance(steps, list)
                    self.assertGreaterEqual(len(set(steps)), 2)
                    for step in steps:
                        self.assertRegex(step, r"\S")
                for value in (guide["question"], guide["owner"], guide["resolution"],
                              cross["measure"], cross["limitations"]):
                    self.assertRegex(value, r"\S")

    def test_secondary_search_preserves_the_primary_population(self):
        for pack in self.packs:
            with self.subTest(pack=pack["id"]):
                primary = split_spl_pipeline(pack["query"])
                query = pack["verification"]["query"]
                parts = split_spl_pipeline(query)
                self.assertNotEqual(parts, primary)
                self.assertNotRegex(query, r"(?i)\b(?:_index_)?(?:earliest|latest)\s*=")
                if pack["kind"] == "events":
                    filters = [p for p in primary if p.startswith(("search ", "where "))]
                    self.assertEqual(parts[:len(filters)], filters)
                    self.assertIn("addinfo", parts)
                    for field in ("earliest_epoch", "latest_epoch", "newest_event_epoch"):
                        self.assertIn(field, query)
                else:
                    self.assertEqual(parts[:2], primary[:2])
                    self.assertTrue(parts[1].endswith(
                        f" splunk_server=local strict=true count={pack['input_limit']}"
                    ))
                    for field in ("inspected_count", "checked_count"):
                        self.assertIn(field, query)

    def test_secondary_search_is_read_only_and_returns_an_aggregate(self):
        for pack in self.packs:
            with self.subTest(pack=pack["id"]):
                query = pack["verification"]["query"]
                check = validate_spl_against_environment(query, known=None)
                self.assertEqual(check["status"], "validated", check["issues"])
                parts = split_spl_pipeline(query)
                stats = max(i for i, part in enumerate(parts) if part.startswith("stats "))
                self.assertNotRegex(parts[stats], r"(?i)\bby\b")
                for part in parts[stats + 1:]:
                    self.assertIn(part.split()[0], {"eval", "addinfo", "rename", "table"})
                output = " ".join(parts[stats:])
                self.assertNotRegex(output, r"(?i)\b(?:_raw|values|list)\b")
                self.assertIn("match_count", output)
                self.assertIn("observed_at_epoch", output)
                columns = pack["verification"]["columns"]
                self.assertTrue(columns)
                self.assertEqual(len(columns), len({c["field"] for c in columns}))
                for column in columns:
                    self.assertIn(column["type"], {"time", "count"})
                    self.assertRegex(column["label"], r"\S")
                    self.assertIn(" AS " + column["field"], output)
