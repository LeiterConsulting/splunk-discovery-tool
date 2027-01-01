import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from chat_comparison import activity_evidence, activity_record, answer, index_references, requests_pair
from chat_reports import Snapshot


def snapshot(stamp, counts, score):
    silent = [name for name, n in counts.items() if not n]
    active = {name: n for name, n in counts.items() if n}
    status = {"status": "ok", "truncated": False}
    return Snapshot(stamp, f"v2_intelligence_blueprint_{stamp}.json", {
        "overview": {"total_indexes": len(counts) + 2},
        "discovered_inventory": {"index_types": dict.fromkeys(counts, "event")},
        "readiness_score": score,
        "discovery_step_status": {"indexes": status.copy(), "analytics:recent_index_activity": status},
        "discovery_metrics": {"freshness": {"status": "measured", "checked_indexes": len(counts),
                                             "active_indexes": len(active), "stale_indexes": silent, "empty_indexes": []}},
        "finding_ledger": [{"data": {"analytics_id": "recent_index_activity", "data": {
            "checked_indexes": len(counts), "recent_event_counts": active, "private": "DO NOT SHOW",
        }}}],
    }, False)


class ChatComparisonTests(unittest.TestCase):
    def setUp(self):
        self.old = snapshot("20261101_110000", {"a": 50, "b": 0}, 70)
        self.new = snapshot("20261102_110000", {"a": 40, "b": 0, "c": 0, "d": 0}, 65)

    def test_reopen_only_the_witness_for_one_claim(self):
        a = activity_record(self.old, "a")
        self.assertEqual(a["fields"], {"recent_event_counts": {"a": 50}})
        self.assertEqual(a["file"], self.old.filename)
        self.assertEqual(a["timestamp"], self.old.timestamp)
        self.assertNotIn("DO NOT SHOW", str(a))
        self.assertEqual(activity_record(self.old, "b")["count"], 0)
        self.assertEqual(activity_record(self.old, "c")["state"], "not_checked")
        self.old.blueprint["discovered_inventory"].clear()
        sample = self.old.blueprint["finding_ledger"][0]["data"]["data"]
        sample["indexes_without_recent_events"] = ["b"]
        legacy = activity_record(self.old, "b")
        self.assertEqual(legacy["state"], "present")
        self.assertIsNone(legacy["count"])
        sample["truncated"] = True
        self.assertEqual(activity_record(self.old, "b")["state"], "incomplete")
        self.assertIsNone(activity_record(self.old, "a")["fields"])

    def test_separate_metric_record_is_recheckable_and_never_an_event_delta(self):
        later = snapshot("20261102_110000", {"b": 8}, 80)
        bp = later.blueprint
        bp["discovered_inventory"]["index_types"]["a"] = "metric"
        bounds = {"earliest_time": "1", "latest_time": "86401"}
        bp["discovery_metrics"]["freshness"].update(bounds)
        bp["finding_ledger"][0]["data"]["data"].update(bounds)
        bp["discovery_metrics"]["metric_activity"] = dict(bounds, status="measured", checked_indexes=1,
                                                          active_indexes=1, indexes=["a"])
        step = bp["discovery_step_status"]["analytics:recent_metric_activity"] = {"status": "ok", "truncated": False}
        bp["finding_ledger"].append({"data": {"analytics_id": "recent_metric_activity",
                                             "data": dict(bounds, recent_metric_points={"a": 512})}})
        row = activity_evidence(self.old, later)["rows"][0]
        self.assertEqual(row["state"], "earlier_only")
        self.assertEqual(row["points"], [None, 512])
        self.assertIsNone(row["later"])
        record = activity_record(later, "a")
        self.assertEqual(record["metric_points"], 512)
        self.assertIsNone(record["count"])
        self.assertIn("512 metric points", answer(self.old, later, "Compare index a activity")["response"])
        step["truncated"] = True
        self.assertIsNone(activity_record(later, "a")["metric_points"])
        step["truncated"] = False
        bp["finding_ledger"][-1]["data"]["data"]["earliest_time"] = "2"
        self.assertIsNone(activity_record(later, "a")["metric_points"])

    def test_dependency_paths_are_per_snapshot_and_limited(self):
        def obj(kind, name, refs, app="ops", inspected=True):
            return dict(kind=kind, name=name, app=app, inspected=inspected, disabled=False,
                        refs=refs, private="never return this")

        graph = {"limited": False, "objects": [
            obj("saved_searches", "Counts", [["index", "a"]]),
            obj("views", "Traffic", [["saved_searches", "Counts"]]),
            obj("views", "Different app", [["saved_searches", "Counts"]], app="other"),
            obj("views", "Hidden", [], inspected=False),
        ]}
        self.old.blueprint["object_dependencies"] = graph
        result = index_references(self.old, "a")
        self.assertEqual(result["state"], "partial")
        self.assertEqual([row["name"] for row in result["matches"]], ["Counts", "Traffic"])
        self.assertEqual(result["matches"][1]["via"], "Counts")
        self.assertNotIn("never return", str(result))
        self.assertEqual(index_references(self.new, "a")["state"], "unavailable")
        self.assertEqual(index_references(self.old, "b")["matches"], [])
        graph["objects"] = [obj("views", str(i), [["index", "a"]]) for i in range(105)]
        self.assertEqual(index_references(self.old, "a")["omitted"], 5)
        graph["objects"] = [{}]
        self.assertEqual(index_references(self.old, "a")["state"], "unavailable")

    def test_dilution_is_coverage_and_sources_are_chronological(self):
        for a, b in [(self.old, self.new), (self.new, self.old)]:
            result = answer(a, b, "Compare the reports")
            text = result["response"]
            self.assertIn("70 → 65", text)
            self.assertIn("1 of 2 active (50.00%) → 1 of 4 active (25.00%)", text)
            self.assertIn("1 (50.00%) → 1 (50.00%)", text)
            self.assertIn("comes from which indexes were checked", text)
            self.assertIn("No shared index switched", text)
            self.assertIn("Recorded event counts differed for 1", text)
            self.assertEqual(result["tool_calls"], [])
            chunks = result["capability_usage"][0]["chunks"]
            self.assertEqual([x["source"] for x in chunks], [self.old.filename, self.new.filename])
            for n, x in enumerate(chunks, 1):
                self.assertIn(f"[{n}]", text)
                self.assertIn(f"[{n}]", x["why"][0])
            self.assertNotIn("DO NOT SHOW", str(result))

    def test_same_totals_do_not_hide_transitions_or_changed_population(self):
        later = snapshot(self.new.timestamp, {"a": 0, "b": 40}, 70)
        text = answer(self.old, later, "Which indexes changed?")["response"]
        self.assertIn("Active to quiet · 1 (`a`)", text)
        self.assertIn("Quiet to active · 1 (`b`)", text)
        self.assertIn("50 → 0 events", text)
        other = snapshot(self.new.timestamp, {"z": 35, "c": 0}, 70)
        text = answer(self.old, other, "Changes?")["response"]
        self.assertIn("no shared set", text)
        self.assertNotIn("Active to quiet", text)

    def test_unchecked_index_is_not_quiet_and_unselected_pairs_are_not_guessed(self):
        self.assertTrue(requests_pair("Compare my two historical reports"))
        self.assertTrue(requests_pair("What changed between the last two runs?"))
        self.assertFalse(requests_pair("Show the readiness score in this report"))
        text = answer(self.old, self.new, "What happened to index=c?")["response"]
        self.assertIn("`c` · not checked → 0 events", text)

    def test_incomplete_sample_cannot_establish_a_transition(self):
        for bad in ("truncated", "counts", "duplicate", "missing", "partial", "overlap", "boolean"):
            later = copy.deepcopy(self.new)
            bp = later.blueprint
            if bad == "truncated":
                bp["discovery_step_status"]["analytics:recent_index_activity"]["truncated"] = True
            elif bad == "counts":
                bp["discovery_metrics"]["freshness"]["checked_indexes"] = 500
            elif bad == "duplicate":
                bp["finding_ledger"] *= 2
            elif bad == "missing":
                del bp["finding_ledger"]
            elif bad == "partial":
                bp["discovery_metrics"]["freshness"]["status"] = "partial"
            elif bad == "overlap":
                bp["discovery_metrics"]["freshness"]["empty_indexes"] = ["a"]
            else:
                bp["finding_ledger"][0]["data"]["data"]["recent_event_counts"]["a"] = True
            text = answer(self.old, later, "Which changed?")["response"]
            self.assertIn("Per-index evidence is incomplete", text, bad)
            self.assertNotIn("No shared index switched", text)

    def test_explicit_subject_beats_ordinary_words_and_reports_gaps(self):
        pair = [snapshot(s.timestamp, {"netops": 5, "network": 0}, 80) for s in (self.old, self.new)]
        for report, start in zip(pair, (100, 90001)):
            bounds = dict(earliest_time=str(start), latest_time=str(start+86400))
            report.blueprint["discovery_metrics"]["freshness"].update(bounds)
            report.blueprint["finding_ledger"][0]["data"]["data"].update(bounds)
        result = answer(*pair, "For index netops, did network costs fall?")["response"]
        self.assertIn("`netops`", result)
        self.assertNotIn("`network`", result)
        self.assertIn("Gap · 0h 58m 21s", result)

    def test_missing_values_and_definition_gaps(self):
        self.old.blueprint = {"overview": {}}
        self.new.blueprint["readiness_score"] = 0
        self.new.partial = True
        text = answer(self.old, self.new, "Compare objects and coverage")["response"]
        self.assertIn("unknown → 0", text)
        self.assertIn("Definition changes are unknown", text)
        self.assertIn("partial", text)
        self.assertNotIn("points)", text)

    def test_side_by_side_orders_sources_and_distinguishes_counts_from_membership(self):
        other = snapshot(self.new.timestamp, {"a": 0, "b": 20, "d": 0}, 70)
        baseline = snapshot(self.old.timestamp, {"a": 50, "b": 0, "c": 0}, 70)
        result = activity_evidence(other, baseline)
        self.assertEqual(result["shared"], {"checked": 2, "active": [1, 1], "only": [1, 1]})
        self.assertEqual(result["sources"][0]["file"], baseline.filename)
        self.assertEqual(result["rows"][0]["later"], 0)
        self.assertEqual(result["rows"][0]["records"], [{"recent_event_counts": {"a": 50}},
                                                        {"freshness.stale_indexes": ["a"]}])
        self.assertIsNone(result["rows"][2]["records"][1])
        self.assertIsNone(result["rows"][2]["later"])
        self.assertEqual([r["state"] for r in result["rows"]],
                         ["events_earlier", "events_later", "earlier_only", "later_only"])
        self.assertNotIn("DO NOT SHOW", str(result))
        self.assertEqual(activity_evidence(self.old, self.new)["rows"][0]["state"], "volume")

    def test_legacy_reports_establish_what_was_reported_but_cannot_prove_a_zero(self):
        other = snapshot(self.new.timestamp, {"a": 0, "b": 0, "c": 0}, 70)
        bp = other.blueprint
        del bp["discovered_inventory"]
        bp["finding_ledger"].append({"kind": "index", "data": {"name": "a"}})
        sample = bp["finding_ledger"][0]["data"]["data"]
        self.assertIsNone(activity_evidence(self.old, other)["shared"])
        sample["indexes_without_recent_events"] = ["b", "a", "c"]
        sample["stale_indexes"] = ["b", "a", "c"]
        pair = activity_evidence(self.old, other)
        self.assertEqual(pair["rows"][0]["records"][1], {"stale_indexes": ["a"], "indexes_without_recent_events": ["a"]})
        self.assertIsNone(pair["rows"][0]["later"])
        self.assertTrue(pair["sources"][1]["untyped"])
        self.assertEqual(pair["shared"]["active"], [1, 0])
        msg = answer(other, self.old, "Which indexes changed?")["response"]
        self.assertIn("50 events → count unknown", msg)
        self.assertNotIn("Active to quiet", msg)
        self.assertNotIn("→ 0 events", msg)
        bp["finding_ledger"].pop()
        self.assertIsNone(activity_evidence(self.old, other)["rows"][0]["later"])
        sample["indexes_without_recent_events"] = ["x", "b", "c"]
        self.assertIsNone(activity_evidence(self.old, other)["shared"])

    def test_contradictory_or_duplicate_entries_hide_the_records(self):
        bp = self.new.blueprint
        saved = bp["discovery_metrics"]["freshness"]
        for bad in (["b", "b", "c"], ["a", "c", "d"], ["c", None, "b"]):
            saved["stale_indexes"] = bad
            self.assertEqual(activity_evidence(self.old, self.new)["rows"], [])

    def test_recorded_bounds_must_agree_and_cover_a_day(self):
        for span in (3600, 86400):
            bp = self.new.blueprint
            bounds = dict(earliest_time="100000", latest_time=str(100000+span))
            bp["discovery_metrics"]["freshness"].update(bounds)
            self.assertIsNone(activity_evidence(self.old, self.new)["shared"])
            bp["finding_ledger"][0]["data"]["data"].update(bounds)
            pair = activity_evidence(self.old, self.new)
            self.assertEqual(pair["shared"] is not None, span == 86400)
        self.assertEqual(pair["sources"][1]["window"], [100000, 186400])

    def test_topics_and_no_live_actions(self):
        self.old.blueprint["recommendations"] = [{"title": "Audit service"}]
        self.new.blueprint["recommendations"] = [{"title": "Validate data"}]
        text = answer(self.old, self.new, "Compare recommendations")["response"]
        self.assertIn("1 only earlier, 1 only later", text)
        self.assertIn("does not prove resolution", text)
        handoff = answer(self.old, self.new, "Run a live search")
        self.assertIn("Latest + live", handoff["response"])
        self.assertEqual(handoff["tool_calls"], [])

    def test_requested_inventory_pair_has_two_ordered_field_citations_only(self):
        for report, apps, version in ((self.old, 14, "9.4.1"), (self.new, 25, "10.4.2")):
            report.blueprint["overview"].update(total_apps=apps, splunk_version=version, total_users=1)
            report.blueprint["object_dependencies"] = {"objects": [
                dict(kind="views", app="private", inspected=report is self.old),
            ]}
        self.new.blueprint["discovery_step_status"]["installed_apps"] = dict(status="ok", truncated=True)
        for question, before, after, path in [
            ("Compare installed app counts", "14 installed apps", "≥25 installed apps", "overview.total_apps"),
            ("Did the Splunk version change?", "9.4.1", "10.4.2", "overview.splunk_version"),
            ("Compare view inspection coverage", "1 of 1 listed view", "0 of 1 listed view", "object_dependencies.objects"),
            ("How many users?", "users unknown", "users unknown", "overview.total_users"),
        ]:
            with self.subTest(question=question):
                result = answer(self.new, self.old, question)
                self.assertEqual(result["report_timestamp"], self.new.timestamp)
                chunks = result["capability_usage"][0]["chunks"]
                self.assertEqual([c["source"] for c in chunks], [self.old.filename, self.new.filename])
                for i, (chunk, value) in enumerate(zip(chunks, (before, after)), 1):
                    self.assertIn(f"[{i}]", chunk["why"][0])
                    self.assertIn(path, chunk["why"][0])
                    self.assertIn(value, chunk["snippet"])
                    self.assertIn(value, result["response"])
                for unrelated in ("private", "Readiness", "24-hour activity", "1 user", "Verified object matches"):
                    self.assertNotIn(unrelated, str(result))

    def test_comparing_one_named_definition_never_substitutes_global_counts(self):
        for question in ("Did the dashboard Orders change?", "Compare saved search 'Orders'", "Compare app Payments",
                         "Compare saved searches named Orders"):
            reply = answer(self.new, self.old, question)
            self.assertIn("verified identity", reply["response"])
            self.assertNotIn("Readiness", str(reply))
            self.assertNotIn("Verified object matches", str(reply))

    def test_changed_views_are_not_global_inspection_counts(self):
        self.old.blueprint["overview"]["knowledge_object_counts"] = {"views": 42}
        result = answer(self.new, self.old, "How many views changed?")
        self.assertIn("Change count for views unknown", result["response"])
        self.assertNotIn("42 views", str(result))
        self.assertNotIn("full inspection", str(result))
        for report in (self.old, self.new):
            kinds = ("views", "macros")
            report.blueprint["object_dependencies"] = {
                "limited": False,
                "objects": [dict(kind=kind, name="example", object_id=str(i) * 64, app="sample",
                                 refs=[], inspected=True, disabled=report is self.old) for i, kind in enumerate(kinds)],
                "sources": {kind: dict(status="ok", verified=1, identity_scope="a" * 64) for kind in kinds},
            }
        text = answer(self.new, self.old, "How many views changed?")["response"]
        self.assertIn("1 had different visible relationships", text)

    def _apps(self, report, *items):
        bp = report.blueprint
        bp["overview"].update(authenticated_user="test", authenticated_user_roles=["one"],
                              total_apps=len(items), splunk_version="10.0", splunk_build="abc")
        listing = dict(status="ok", truncated=False, tool="splunk_get_knowledge_objects")
        bp["environment_profile"] = {"installed_apps": dict(listing, items=[
            dict(name=name, version=version, author="PRIVATE") for name, version in items
        ])}
        bp["discovery_step_status"].update(
            installed_apps=dict(listing, rows=len(items)),
            platform_info=dict(status="ok", truncated=False, rows=1, tool="splunk_get_info"),
        )

    def test_environment_handoff_cites_each_version_in_its_own_report(self):
        self._apps(self.old, ("orders", "1.3"), ("legacy", "1.0"))
        self._apps(self.new, ("store", "1.0"), ("orders", "2.8"))
        question = "Compare environment changes between these reports"
        self.assertTrue(requests_pair(question))
        for prompt in (question, "Which apps changed?", "Compare app versions", "Which versions changed?",
                       "What changed in the installed applications between these two runs?"):
            with self.subTest(prompt=prompt):
                reply = answer(self.new, self.old, prompt)
                self.assertEqual(reply["report_route"], "local")
                self.assertEqual(reply["comparison_topic"], "environment")
                self.assertEqual(reply["report_timestamp"], self.new.timestamp)
                self.assertEqual(reply["compare_report_timestamp"], self.old.timestamp)
                self.assertEqual(reply["tool_calls"], [])
                self.assertIn("`orders`", reply["response"])
                self.assertIn("`1.3` [1] → `2.8` [2]", reply["response"])
                self.assertIn("Earlier only · 1. Later only · 1", reply["response"])
                self.assertIn("cannot prove creation or removal", reply["response"])
                chunks = reply["capability_usage"][0]["chunks"]
                self.assertEqual([chunk["source"] for chunk in chunks], [self.old.filename, self.new.filename])
                for i, version in enumerate(("1.3", "2.8")):
                    self.assertIn(f"environment_profile.installed_apps.items[{i}]", chunks[i]["why"][0])
                    self.assertIn(version, chunks[i]["snippet"])
                    self.assertNotIn(version, chunks[1-i]["snippet"])
                for text in ("PRIVATE", "Readiness", "24-hour activity"):
                    self.assertNotIn(text, str(reply))

    def test_environment_coverage_never_infers_a_change_from_missing_definitions(self):
        for subject in ("dashboards", "saved searches", "macros", "alerts"):
            with self.subTest(subject=subject):
                reply = answer(self.old, self.new, f"Which {subject} changed?")
                self.assertIn("comparison unavailable", reply["response"])
                self.assertNotIn("Readiness", str(reply))
                self.assertNotIn("0 changed", reply["response"])
                self.assertEqual(len(reply["capability_usage"][0]["chunks"]), 2)
        result = answer(self.old, self.new, "Compare changes in dashboards, saved searches, macros and alerts")
        self.assertIn("Views include dashboards", result["response"])
        self.assertIn("Alert candidates overlap saved searches", result["response"])

    def test_broad_question_keeps_index_context_and_compares_environment(self):
        self._apps(self.old, ("shop", "1.2"))
        self._apps(self.new, ("shop", "1.3"))
        result = answer(self.new, self.old, "What changed?")
        for phrase in ("Apps & versions", "1.2", "1.3", "Index activity", "Checked in both runs"):
            self.assertIn(phrase, result["response"])

    def test_environment_summary_screens_report_markup_and_does_not_swallow_other_requests(self):
        for report, version in ((self.old, "1.0"), (self.new, "2.8")):
            self._apps(report, ("`[99](https://example.test)`", version))
        result = answer(self.old, self.new, "Which app versions changed?")
        for text in ("[99]", "https:", "PRIVATE"):
            self.assertNotIn(text, str(result))
        for question in ("Which indexes changed?", "Compare installed app counts", "Did the Splunk version change?",
                         "Which macros changed for app shop?", "Did dashboard Sales change?",
                         "Compare view inspection coverage", "Compare my two historical reports"):
            self.assertNotIn("comparison_topic", answer(self.old, self.new, question), question)
