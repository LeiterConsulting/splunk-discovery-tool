import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from chat_comparison import answer, requests_pair
from chat_reports import Snapshot


def snapshot(stamp, counts, score):
    silent = [name for name, n in counts.items() if not n]
    active = {name: n for name, n in counts.items() if n}
    status = {"status": "ok", "truncated": False}
    return Snapshot(stamp, f"v2_intelligence_blueprint_{stamp}.json", {
        "overview": {"total_indexes": len(counts) + 2},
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

    def test_missing_values_and_definition_gaps(self):
        self.old.blueprint = {"overview": {}}
        self.new.blueprint["readiness_score"] = 0
        self.new.partial = True
        text = answer(self.old, self.new, "Compare objects and coverage")["response"]
        self.assertIn("unknown → 0", text)
        self.assertIn("Definition changes are unknown", text)
        self.assertIn("partial", text)
        self.assertNotIn("points)", text)

    def test_topics_and_no_live_actions(self):
        self.old.blueprint["recommendations"] = [{"title": "Audit service"}]
        self.new.blueprint["recommendations"] = [{"title": "Validate data"}]
        text = answer(self.old, self.new, "Compare recommendations")["response"]
        self.assertIn("1 only earlier, 1 only later", text)
        self.assertIn("does not prove resolution", text)
        handoff = answer(self.old, self.new, "Run a live search")
        self.assertIn("Latest + live", handoff["response"])
        self.assertEqual(handoff["tool_calls"], [])
