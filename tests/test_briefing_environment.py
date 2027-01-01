"""Single-report Briefing evidence must be scoped to fields actually present in the blueprint."""

import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from discovery.briefing_environment import environment_briefing


def sample():
    bounds = dict(earliest_time="100", latest_time="86500")
    receipt = dict(status="ok", truncated=False, rows_confirmed=True)
    source = dict(status="ok", verified=1, identity_scope="private")
    search = dict(kind="saved_searches", app="private", inspected=True, refs=[["index", "private"]], disabled=False)
    counts = dict(views=1, saved_searches=1, macros=0, data_models=1, lookups=0)
    return {
        "overview": dict(splunk_version="10.1.2", splunk_build="abc123", deployment_type="enterprise",
                         server_roles=["search_head", "private"], user_scope="authenticated_user_context",
                         total_users=1, authenticated_user="private", total_indexes=3, total_hosts=12,
                         total_sourcetypes=8, total_sources=10, total_kv_collections=0,
                         total_index_size_mb=100, data_volume_24h_mb=0,
                         knowledge_object_counts=counts, total_knowledge_objects=3),
        "environment_profile": {"installed_apps": dict(receipt, items=[{"name": "private"}])},
        "discovery_step_status": dict.fromkeys([
            "platform_info", "installed_apps", "indexes", "hosts", "sources", "sourcetypes",
            "kv_collections", "license_usage_24h", "analytics:recent_index_activity",
            "analytics:recent_metric_activity", *("knowledge_objects:" + k for k in counts)
        ], receipt),
        "discovered_inventory": {"index_types": {"private": "event", "other": "event", "sensor": "metric"}},
        "discovery_metrics": {
            "freshness": dict(bounds, status="measured", active_indexes=1, checked_indexes=2,
                              stale_indexes=["other"], empty_indexes=[]),
            "metric_activity": dict(bounds, status="measured", active_indexes=1, checked_indexes=1, indexes=["sensor"])
        },
        "finding_ledger": [
            {"data": {"analytics_id": "recent_index_activity", "data": dict(
                bounds, checked_indexes=2, recent_event_counts={"private": 750}, indexes_without_recent_events=["other"])}},
            {"data": {"analytics_id": "recent_metric_activity", "data": dict(bounds, recent_metric_points={"sensor": 5})}}
        ],
        "finding_ledger_summary": {"analytics": {"included": 2, "total": 2}},
        "object_dependencies": {
            "limited": False,
            "sources": dict(views=dict(source, verified=2), saved_searches=source, macros=dict(source, verified=0),
                            alerts=dict(source, policy="saved-search-alerts-v1")),
            "objects": [search, dict(search, kind="views"), dict(search, kind="views", inspected=False, refs=[]),
                        dict(search, kind="alerts", alert_flags=dict(
                            tracked=True, scheduled=True, threshold=False, condition=False))]
        },
        "recommendations": [{"title": "private", "description": "private"}],
        "suggested_use_cases": [], "llm_status": {"recommendations": {"detail": "private"}}
    }


class EnvironmentBriefingTests(unittest.TestCase):
    def read(self, bp, **kwargs):
        result = environment_briefing(bp, **kwargs)
        self.assertNotIn("private", json.dumps(result))
        self.assertLessEqual(len(result["attention"]), 3)
        sections = {s["id"]: {f["label"]: f for f in s["facts"]} for s in result["sections"]}
        for suggestion in result["attention"]:
            self.assertIn(suggestion["section"], sections)
            self.assertTrue(suggestion["paths"])
        for row in [*result["attention"], *(f for s in sections.values() for f in s.values())]:
            for path in row["paths"]:
                value = bp
                for key in path.split("."):
                    self.assertIn(key, value, path)
                    value = value[key]
        return sections

    def test_exact_listing_and_inspection_are_different_populations(self):
        report = sample()
        sections = self.read(report)
        self.assertEqual(sections["platform"]["Splunk version"]["value"], "10.1.2 · build abc123")
        self.assertEqual(sections["platform"]["Installed apps"]["value"], "1")
        self.assertEqual(sections["platform"]["User scope"]["value"], "Caller only")
        self.assertEqual(sections["objects"]["Views"]["value"], "1")
        views = sections["dependencies"]["Views"]
        self.assertEqual(views["value"], "1 of 2 inspected · 1 with app scope")
        self.assertTrue(views["limited"])
        self.assertEqual(sections["dependencies"]["Direct index references"]["value"], "1")
        self.assertFalse(sections["dependencies"]["Macros"]["limited"])
        self.assertTrue(self.read(report, partial=True)["dependencies"]["Macros"]["limited"])
        self.assertEqual(sections["alerts"]["Alert candidates"]["value"], "1")
        self.assertEqual(sections["alerts"]["Enabled and scheduled"]["value"], "1")
        self.assertEqual(sections["alerts"]["KV Store collections"]["value"], "0")
        self.assertEqual(sections["coverage"]["Recommendations"]["value"], "1")

    def test_unconfirmed_rows_and_failed_steps_cannot_imply_absence(self):
        report = sample()
        report["discovery_step_status"].update(
            hosts=dict(status="ok", truncated=False, rows_confirmed=False),
            kv_collections=dict(status="ok", truncated=True),
            sources=dict(status="error", error="private"),
            indexes=dict(status="ok", truncated=False, rows=3, standard_rows=2))
        report["object_dependencies"]["sources"]["alerts"]["status"] = "unverified"
        report["environment_profile"]["splunk_version"] = "10.2.1"
        report["finding_ledger_summary"]["analytics"]["total"] = 5
        sections = self.read(report)
        self.assertEqual(sections["platform"]["Splunk version"]["value"], "Unknown")
        self.assertEqual(sections["data"]["Hosts"]["value"], "≥12")
        self.assertEqual(sections["data"]["Sources"]["value"], "Unknown")
        self.assertEqual(sections["data"]["Retained size"]["value"], "≥100 MB")
        self.assertEqual(sections["alerts"]["KV Store collections"]["value"], "Unknown")
        self.assertEqual(sections["alerts"]["Alert candidates"]["value"], "Unknown")
        self.assertTrue(sections["coverage"]["Collection steps"]["limited"])
        self.assertEqual(sections["coverage"]["Ledger entries"]["value"], "2 of 5 included")

    def test_positive_membership_is_not_volume_and_activity_requires_a_witness(self):
        report = sample()
        sections = self.read(report)
        self.assertEqual(sections["data"]["Licensed ingest"]["value"], "0 MB")
        activity = sections["activity"]
        self.assertEqual(activity["With events"]["value"], "1 of 2")
        self.assertEqual(activity["Previously populated but quiet"]["value"], "1")
        self.assertEqual(activity["With metric points"]["value"], "1 of 1")
        self.assertIn("UTC", activity["Search window"]["value"])
        report["finding_ledger"][1]["data"]["data"]["latest_time"] = "87500"
        report["finding_ledger"][0]["data"]["data"]["recent_event_counts"]["other"] = 5
        activity = self.read(report)["activity"]
        self.assertEqual(activity["With events"]["value"], "Unknown")
        self.assertEqual(activity["With metric points"]["value"], "Unknown")
        self.assertNotIn("Previously populated but quiet", activity)

    def test_dynamic_reference_is_not_an_index_and_unknown_app_scope_is_not_an_inspection(self):
        report = sample()
        obj = report["object_dependencies"]["objects"][1]
        obj.update(refs=[["index", "*"]], app="eai:appName")
        facts = self.read(report)["dependencies"]
        self.assertEqual(facts["Direct index references"]["value"], "Unknown")
        self.assertEqual(facts["Views"]["value"], "1 of 2 inspected · 0 with app scope")

    def test_daily_search_and_classification_hints_stay_separate_from_observed_activity(self):
        report = sample()
        report["discovery_step_status"]["analytics:daily_event_trend"] = dict(status="ok", truncated=False)
        days = [{"_time": n * 86400, "count": str(n)} for n in range(7)]
        report["finding_ledger"].append({"data": {
            "analytics_id": "daily_event_trend", "data": dict(complete_days=7, daily_volumes=days)}})
        report["classification_map"] = {"Business": {"source_count": 3}, "Security": {"source_count": 0},
                                        "private": {"source_count": 99}}
        report["llm_status"]["recommendations"]["fallback_used"] = True
        sections = self.read(report)
        self.assertEqual(sections["activity"]["Separate daily search"]["value"], "21 events in 7 daily buckets")
        self.assertEqual(sections["activity"]["With events"]["value"], "1 of 2")
        self.assertEqual(sections["coverage"]["Suggested categories"]["value"], "Business")
        self.assertEqual(sections["coverage"]["Recommendations"]["value"], "1 · local fallback")
        days[-1]["_time"] = days[0]["_time"]
        self.assertEqual(self.read(report)["activity"]["Separate daily search"]["value"], "Unknown")

    def test_missing_receipts_and_sparse_historical_reports(self):
        for bp in ({}, {"overview": {"total_hosts": 0, "total_kv_collections": 0, "total_users": 1}},
                   {"overview": None, "object_dependencies": {"objects": [None]}, "discovery_step_status": []}):
            with self.subTest(bp=bp):
                sections = self.read(bp)
                self.assertEqual(len(sections), 7)
                for section in sections.values():
                    for fact in section.values():
                        self.assertEqual(fact["value"], "Unknown")
                        self.assertTrue(fact["limited"])
                self.assertFalse(environment_briefing(bp)["attention"])
