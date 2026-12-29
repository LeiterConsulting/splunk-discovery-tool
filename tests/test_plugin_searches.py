"""Offline checks of the reviewed searches. These do not execute SPL."""

import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from capabilities.plugin_store import package_available
from spl.spl_utils import split_spl_pipeline, validate_spl_against_environment


class PluginSearchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = ROOT / "plugins/m26_14_advisor/plugin.json"
        cls.packs = {
            p["id"]: p for p in json.loads(path.read_text(encoding="utf-8"))["packs"]
        }

    def test_pinned_searches_pass_discovery_safety_and_structure_checks(self):
        self.assertTrue(package_available("m26_14_advisor"))
        for name, pack in self.packs.items():
            with self.subTest(pack=name):
                result = validate_spl_against_environment(pack["query"], known=None)
                self.assertTrue(result["safety"]["allowed"], result["safety"]["reason"])
                self.assertEqual(result["status"], "validated", result["issues"])

    def test_retention_keeps_both_count_fields_when_splunk_deduplicates_stats(self):
        query = self.packs["retention_and_searchability"]["query"]
        stats, project = split_spl_pipeline(query)[-2:]
        self.assertEqual(stats.count("count(seconds)"), 1)
        self.assertIn("count(seconds) AS match_count", stats)
        self.assertIn("checked_count=match_count", project)

    def test_saved_search_filters_distinguish_disabled_unreadable_and_matching_rows(
        self,
    ):
        for name in ("alert_and_detection_posture", "ioc_and_anomaly_signals"):
            with self.subTest(pack=name):
                pack = self.packs[name]
                start, source, flags, checked, counts, stamp = split_spl_pipeline(
                    pack["query"]
                )
                self.assertEqual(start, "")
                self.assertEqual(
                    source,
                    "rest /servicesNS/-/-/saved/searches splunk_server=local "
                    f"strict=true count={pack['input_limit']}",
                )
                self.assertIn("disabled_flag=lower(trim(tostring(disabled)))", flags)
                self.assertIn(
                    'if(in(disabled_flag,"1","true") OR (in(disabled_flag,"0","false") AND ',
                    checked,
                )
                self.assertIn(
                    'count(eval(checked=1 AND in(disabled_flag,"0","false") AND ',
                    counts,
                )
                self.assertEqual(stamp, "eval observed_at_epoch=now()")
                if name == "alert_and_detection_posture":
                    self.assertIn(
                        "tracking=lower(trim(tostring('alert.track')))", flags
                    )
                    self.assertIn("kind=lower(trim(alert_type))", flags)
                    self.assertIn(
                        'len(kind)>0 AND in(tracking,"0","false","1","true") '
                        "AND isnotnull(alert_threshold)",
                        checked,
                    )
                    self.assertIn(
                        'kind!="always" OR in(tracking,"1","true") OR '
                        "len(trim(tostring(alert_threshold)))>0",
                        counts,
                    )
                else:
                    self.assertIn(
                        "len(trim('search'))>0 AND len(trim(title))>0", checked
                    )
