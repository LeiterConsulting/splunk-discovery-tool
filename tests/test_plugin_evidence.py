"""Offline checks for the evidence contract using synthetic, caller-scoped receipts."""

from copy import deepcopy
import json
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from capabilities.evidence import build_profile, compare, summarize
from capabilities import plugin_checks


MANIFEST = json.loads((ROOT / "plugins/m26_14_advisor/plugin.json").read_text(encoding="utf-8"))
PACKS = {p["id"]: p for p in MANIFEST["packs"]}
NETWORK = PACKS["network_visibility_coverage"]
RETENTION = PACKS["retention_and_searchability"]
END = 1_800_000_000
DAY = 86400


def event(age=360, seconds=DAY, **overrides):
    row = dict(match_count="4", newest_event_epoch=str(END - age), earliest_epoch=str(END - seconds),
               latest_epoch=str(END), observed_at_epoch=str(END + 2))
    return {**row, **overrides}


def settings(**overrides):
    row = dict(match_count="2", inspected_count="2", checked_count="2", observed_at_epoch=str(END))
    return {**row, **overrides}


def inventory(hosts=1):
    counts = dict(indexes=1, hosts=hosts, sources=1, sourcetypes=2)
    return {
        "generated_at": "2026-12-28T13:10:24+00:00",
        "overview": {f"total_{key}": value for key, value in counts.items()},
        "discovery_step_status": {k: dict(status="ok", rows=v, rows_confirmed=True, truncated=False)
                                  for k, v in counts.items()},
    }


def area(profile, key="inventory_visibility"):
    return next(a for a in profile["areas"] if a["id"] == key)


class GatewayEvidenceTests(unittest.TestCase):
    def check_receipt(self, result):
        selection = plugin_checks.Validation(pack_id=NETWORK["id"], earliest="-1d")
        call, window = plugin_checks.plan(NETWORK, selection, END)
        self.assertEqual(call["params"]["arguments"]["earliest_time"], str(END - DAY))
        _, proven, _ = plugin_checks.read_receipt({"result":result}, window)
        return proven, window["verified"]

    def test_diagnostics_and_contradictory_receipts(self):
        receipt = {"complete": True, "results": [event()]}
        self.assertEqual(self.check_receipt({"structuredContent": receipt}), (True, True))
        self.assertEqual(self.check_receipt({"isDone":"1","isFailed":"0","structuredContent": receipt}), (True, True))
        for changed in ({"partial": True}, {"isDone": False}, {"dispatchState":"RUNNING"},
                        {"isFinalized": "1"}, {"sampled": True}, {"warnings": ["missing peer"]},
                        {"truncated": True}, {"total_rows": 4}, {"complete": False}):
            with self.subTest(changed=changed):
                self.assertEqual(self.check_receipt({**changed, "structuredContent":receipt}), (False, True))
        self.assertEqual(self.check_receipt({"structuredContent":{"results":[event()]}}), (False, True))
        text = {"type":"text", "text":json.dumps(receipt)}
        self.assertEqual(self.check_receipt({"content":[text]}), (True, True))
        with self.assertRaises(plugin_checks.CheckFailure):
            self.check_receipt({"content":[text, {"type":"text","text":"warning"}]})

    def test_shifted_window_same_duration_and_unverified_empty(self):
        for rows in ([], [event(earliest_epoch=END - DAY - 5, latest_epoch=END - 5)]):
            self.assertEqual(self.check_receipt({"structuredContent":{"results":rows,"complete":True}}), (False, False))
        with self.assertRaises(plugin_checks.CheckFailure):
            plugin_checks.plan(dict(NETWORK, query="search index=demo earliest=-30d"),
                               plugin_checks.Validation(pack_id=NETWORK["id"]), END)


class SavedEvidenceTests(unittest.TestCase):
    def test_text_and_scores_cannot_create_or_remove_evidence(self):
        report = inventory()
        original = deepcopy(report)
        profile = build_profile(MANIFEST, report)
        self.assertEqual(report, original)
        self.assertEqual(profile["source"]["generated_at"], report["generated_at"])
        self.assertEqual(area(profile)["status"], "observed")
        self.assertEqual(area(profile)["evidence"][1]["path"], "overview.total_hosts")
        self.assertEqual(area(profile, "data_retention")["status"], "unknown")
        self.assertEqual(area(profile, "collection_operations")["evidence"], [])
        report.update(recommendations=[{"title": "Add alerts and audit logging. No long retention is in place."}],
                      trend_signals={"recommendation_by_domain": {"security": 45}},
                      classification_map={"security": {"source_count": 20}}, coverage_gaps=[{"gap": "network"}],
                      readiness_score=100, risk_register=[{"risk": "all good"}])
        report["overview"]["authenticated_user"] = "private"
        self.assertEqual(build_profile(MANIFEST, report), profile)
        self.assertNotRegex(json.dumps(profile), r"score|readiness_estimate|private")

    def test_only_validated_counts_support_zero_partial_and_unknown(self):
        self.assertFalse(build_profile(MANIFEST, {})["has_data"])
        self.assertTrue(all(a["status"] == "unknown" for a in build_profile(MANIFEST, {})["areas"]))
        verified_zero = area(build_profile(MANIFEST, inventory(0)))
        self.assertEqual(verified_zero["status"], "observed")
        self.assertEqual(verified_zero["evidence"][1]["value"], 0)
        for bad in (None, False, -1, 1.1, "1", 2**54):
            with self.subTest(bad=bad):
                self.assertEqual(len(area(build_profile(MANIFEST, inventory(bad)))["evidence"]), 1)
        for change in (dict(status="error", error="private"), dict(rows=12), dict(status="skipped")):
            report = inventory()
            report["discovery_step_status"]["hosts"].update(change)
            result = area(build_profile(MANIFEST, report))
            self.assertEqual(result["status"], "partial")
            self.assertEqual(len(result["evidence"]), 1)
            self.assertNotIn("private", json.dumps(result))
        limited = inventory()
        limited["overview"]["truncated"] = {"hosts": True}
        self.assertFalse(area(build_profile(MANIFEST, limited))["evidence"][1]["complete"])
        self.assertEqual(area(build_profile(MANIFEST, {"overview": {"total_hosts": 0}}))["status"], "unknown")

    def test_unconfirmed_historical_counts_cannot_establish_zero_or_a_change(self):
        current = build_profile(MANIFEST, inventory(4))
        for missing_or_false in ("rows", "rows_confirmed", "false"):
            for hosts in (0, 3):
                with self.subTest(field=missing_or_false, hosts=hosts):
                    report = inventory(hosts)
                    step = report["discovery_step_status"]["hosts"]
                    if missing_or_false == "false":
                        step["rows_confirmed"] = False
                    else:
                        del step[missing_or_false]
                    prior = build_profile(MANIFEST, report)
                    evidence = area(prior)["evidence"]
                    self.assertEqual(area(prior)["status"], "partial")
                    self.assertEqual(len(evidence), 2 if hosts else 1)
                    if hosts:
                        self.assertFalse(evidence[1]["complete"])
                    change = area(compare(current, prior))["changes"][1]
                    self.assertEqual(change["baseline"], hosts or None)
                    self.assertIsNone(change["delta"])

    def test_saved_search_completeness_uses_its_own_collector(self):
        saved = "knowledge_objects:saved_searches"
        flags = {"knowledge_objects": True, "knowledge_objects:views": True}
        report = {
            "overview": {"knowledge_object_counts": {"saved_searches": 3, "views": 50}, "truncated": dict(flags)},
            "discovery_metrics": {"truncated": dict(flags)},
            "discovery_step_status": {
                saved: dict(status="ok", rows=3, rows_confirmed=True, truncated=False),
                "knowledge_objects:views": dict(status="ok", rows=50, truncated=True),
            },
        }
        measured = area(build_profile(MANIFEST, report), "collection_operations")
        self.assertEqual(measured["status"], "observed")
        self.assertEqual(measured["evidence"][0]["value"], 3)
        for section in ("overview", "discovery_metrics", "discovery_step_status"):
            with self.subTest(section=section):
                limited = deepcopy(report)
                if section == "discovery_step_status":
                    limited[section][saved]["truncated"] = True
                else:
                    limited[section]["truncated"][saved] = True
                self.assertEqual(area(build_profile(MANIFEST, limited), "collection_operations")["status"], "partial")

    def test_activity_needs_a_typed_and_reconciled_window(self):
        bounds = dict(earliest_time=str(END-DAY), latest_time=str(END))
        sample = dict(bounds, checked_indexes=1, recent_event_counts={"private": 3})
        report = {
            "discovered_inventory": {"index_types": {"private": "event"}},
            "discovery_step_status": {"analytics:recent_index_activity": {"status": "ok", "truncated": False}},
            "discovery_metrics": {"freshness": dict(bounds, status="measured", active_indexes=1,
                                                    checked_indexes=1, stale_indexes=[], empty_indexes=[])},
            "finding_ledger": [{"data": {"analytics_id": "recent_index_activity", "data": sample}}],
        }
        profile = build_profile(MANIFEST, report)
        self.assertEqual(area(profile, "log_management")["status"], "observed")
        self.assertEqual(profile["source"]["activity_window"], {"earliest_epoch": END-DAY, "latest_epoch": END})
        self.assertNotIn("private", json.dumps(profile))
        sample["latest_time"] = str(END-1)
        self.assertEqual(area(build_profile(MANIFEST, report), "log_management")["status"], "unknown")

    def test_differences_require_both_measurements_and_matching_rules(self):
        current = build_profile(MANIFEST, inventory(7))
        previous = build_profile(MANIFEST, inventory(2))
        self.assertEqual(area(compare(current, previous))["changes"][1]["delta"], 5)
        report = inventory(2)
        report["discovery_step_status"]["hosts"]["truncated"] = True
        for baseline in (build_profile(MANIFEST, report), build_profile(MANIFEST, {}), dict(previous, version="2.0.0")):
            diff = area(compare(current, baseline))["changes"][1]
            self.assertIsNone(diff["delta"])
            self.assertIn(diff["baseline"], (None, 2))

    def test_unrelated_manifest_cannot_reach_arbitrary_report_paths(self):
        manifest = dict(id="fixture", framework="Example", version="1", packs=[], areas=[
            dict(id="test", title="Test", claim="What was counted?", limitations=[], next_check="Review.",
                 rules=[dict(surface="hosts", label="Visible hosts"),
                        dict(surface="overview.authenticated_user", label="Unsupported")])])
        report = inventory()
        report["overview"]["authenticated_user"] = 12345
        result = build_profile(manifest, report)
        self.assertEqual(result["areas"][0]["status"], "partial")
        self.assertEqual(result["areas"][0]["evidence"][0]["label"], "Visible hosts")
        self.assertNotIn("12345", json.dumps(result))


class LiveEvidenceTests(unittest.TestCase):
    def test_native_review_is_scoped_and_never_changes_the_primary_search(self):
        summary = summarize(NETWORK, [event()], complete=True, window_seconds=DAY)
        self.assertIsNone(plugin_checks.native_review(NETWORK, summary, {"verified": False}))
        for changed in ({"complete": False}, {"sample_rows": []}):
            self.assertIsNone(plugin_checks.native_review(NETWORK, {**summary, **changed}, {"verified": True}))
        first, second = [plugin_checks.native_review(NETWORK, summary, {"verified": True}) for _ in range(2)]
        self.assertNotEqual(first["tag"], second["tag"])
        self.assertTrue(first["query"].startswith(NETWORK["verification"]["query"] + " | eval review_code="))
        self.assertIn(first["tag"], first["query"])
        self.assertEqual(first["fields"], ["match_count", "earliest_epoch", "latest_epoch", "newest_event_epoch"])
        self.assertNotIn("review_code", NETWORK["query"])

    def test_native_review_needs_an_uncapped_inventory_and_both_retention_bounds(self):
        for total in (2, RETENTION["input_limit"]):
            row = settings(inspected_count=total, checked_count=total, match_count=total,
                           min_seconds=100, max_seconds=300)
            summary = summarize(RETENTION, [row], complete=True, window_seconds=0, paged=True)
            self.assertTrue(summary["complete"])
            review = plugin_checks.native_review(RETENTION, summary, {})
            if total == RETENTION["input_limit"]:
                self.assertIsNone(review)
            else:
                self.assertEqual(review["fields"], ["match_count", "inspected_count", "checked_count",
                                                    "min_seconds", "max_seconds"])

    def test_package_is_data_only_with_bounded_aggregates_and_one_window(self):
        self.assertEqual(len(PACKS), 8)
        self.assertEqual(len(MANIFEST["packs"]), len(PACKS))
        self.assertEqual(len(MANIFEST["areas"]), 5)
        for pack in PACKS.values():
            with self.subTest(pack=pack["id"]):
                query = pack["query"]
                self.assertNotRegex(query, re.compile(r"\b(?:earliest|latest)\s*=|\|\s*metadata\b", re.I))
                self.assertIn("| stats count", query)
                self.assertIn(" AS match_count", query)
                if pack["kind"] == "events":
                    self.assertIn("| addinfo", query)
                    self.assertIn(" AS newest_event_epoch", query)
                    self.assertEqual(summarize(pack, [event()], complete=True, window_seconds=DAY)["status"], "observed")
                else:
                    self.assertIn(f"strict=true count={pack['input_limit']}", query)
                    self.assertNotIn("freshness_seconds", pack)
                    row = settings()
                    if "range" in pack:
                        row.update(min_seconds="0", max_seconds="31536000")
                    result = summarize(pack, [row], complete=True, window_seconds=0)
                    self.assertEqual(result["status"], "observed")
                    self.assertNotIn("window_seconds", result)

    def test_row_presence_or_unconfirmed_empty_cannot_establish_a_conclusion(self):
        for complete in (False, None, 1, "true"):
            for rows in ([], [event()], [event(match_count="0", newest_event_epoch=None)]):
                result = summarize(NETWORK, rows, complete=complete, window_seconds=DAY)
                self.assertEqual(result["status"], "partial")
                self.assertFalse(result["complete"])
        missing = summarize(NETWORK, [], complete=True, window_seconds=DAY)
        self.assertEqual(missing["status"], "unknown")
        result = summarize(NETWORK, [event(match_count=0, newest_event_epoch="")], complete=True, window_seconds=DAY)
        self.assertEqual(result["status"], "gap")
        self.assertTrue(result["complete"])
        self.assertNotIn("No network data", result["headline"])

    def test_unconfirmed_receipts_show_measurements_and_limits_without_a_verdict(self):
        row = event()
        result = summarize(NETWORK, [row], complete=False, window_seconds=DAY)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["newest_event_epoch"], float(row["newest_event_epoch"]))
        self.assertNotIn("age_seconds", result)
        zero = summarize(NETWORK, [event(match_count=0, newest_event_epoch=None)], complete=False, window_seconds=DAY)
        self.assertEqual(zero["status"], "partial")
        self.assertIn("zero matches", zero["headline"])
        row = settings(inspected_count=5000, checked_count=4999, match_count=4999, min_seconds=100, max_seconds=200)
        result = summarize(RETENTION, [row], complete=False, window_seconds=0)
        self.assertEqual(result["status"], "partial")
        self.assertFalse(result["complete"])
        self.assertIn("4,999 of 5,000", " ".join(result["findings"]))
        self.assertIn("100 to 200", " ".join(result["findings"]))
        self.assertIn("5,000-entry limit", " ".join(result["limitations"]))
        self.assertIn("could not be evaluated", " ".join(result["limitations"]))

    def test_event_time_is_checked_against_threshold_and_exact_window(self):
        for window, age, expected in ((3600, 360, "observed"), (DAY, DAY, "observed"),
                                      (DAY * 2, DAY + 1, "stale"), (3600, 10000 * 3600, "out_of_scope"),
                                      (3600, 0, "out_of_scope"), (3600, -1, "out_of_scope")):
            with self.subTest(window=window, age=age):
                row = event(age, window)
                result = summarize(NETWORK, [row], complete=True, window_seconds=window)
                self.assertEqual(result["status"], expected)
                self.assertEqual(result["newest_event_epoch"], END - age)
                self.assertEqual(result["freshness_seconds"], DAY)
                if expected != "out_of_scope":
                    self.assertEqual(result["age_seconds"], age)
        self.assertEqual(summarize(NETWORK, [event()], complete=True, window_seconds=3600)["status"], "out_of_scope")

    def test_malformed_rows_neither_leak_values_nor_claim_observation(self):
        for rows in ([None], [event(), event()], [dict(last_seen_hours=0.1)], [event(match_count=True)],
                     [event(newest_event_epoch="NaN")], [event(earliest_epoch=None)], [event(match_count=0)],
                     [event(match_count="1.0")], [event(error="private")], [event(observed_at_epoch=float("inf"))]):
            result = summarize(NETWORK, rows, complete=True, window_seconds=DAY)
            self.assertEqual(result["status"], "unknown")
            self.assertFalse(result["sample_rows"])
            self.assertNotIn("private", json.dumps(result, allow_nan=False))

    def test_snapshots_are_limited_to_readable_settings_and_never_establish_recovery(self):
        row = settings(min_seconds="1", max_seconds="1000000000")
        for change, expected in (({}, "observed"), (dict(inspected_count=3), "partial"),
                                 (dict(inspected_count=5000, checked_count=5000, match_count=5000), "partial"),
                                 (dict(min_seconds=-1), "unknown"), (dict(max_seconds=0), "unknown"),
                                 (dict(match_count=0), "unknown"), (dict(checked_count=1), "unknown")):
            result = summarize(RETENTION, [dict(row, **change)], complete=True, window_seconds=0)
            self.assertEqual(result["status"], expected)
            self.assertIn("recovery", " ".join(result["limitations"]))
            self.assertNotIn("age_seconds", result)
        alert = PACKS["alert_and_detection_posture"]
        for seen, expected in ((0, "unknown"), (2, "gap")):
            row = settings(inspected_count=seen, checked_count=seen, match_count=0)
            self.assertEqual(summarize(alert, [row], complete=True, window_seconds=0)["status"], expected)
