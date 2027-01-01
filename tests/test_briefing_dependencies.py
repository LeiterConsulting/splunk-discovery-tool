"""Known paths, missing targets and boundaries in a synthetic saved report."""
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from discovery.briefing_dependencies import dependency_trace
from tests.test_briefing_changes import fixture


def example():
    bp = fixture()
    graph = bp["object_dependencies"]
    rows = graph["objects"]
    rows[2]["bindings"] = {"Order failures": rows[3]["object_id"]}
    rows[3].update(refs=[["macros", "recent_orders"]], owner="PRIVATE", search="PRIVATE")
    rows[4]["refs"] = rows[3]["refs"]
    rows[0]["refs"].append(["macros", "recent_orders"])
    rows.append(dict(rows[2], app="delivery", name="Shipment delays", object_id="9"*64))
    rows.append(dict(rows[2], name="Channel health", object_id="8"*64, bindings={"Order failures": "not_visible"}))
    graph["sources"]["views"]["verified"] += 2
    return bp


class DependencyTests(unittest.TestCase):
    def setUp(self):
        self.bp = example()
        self.graph = self.bp["object_dependencies"]
        self.rows = self.graph["objects"]

    def trace(self, i):
        return dependency_trace(self.bp, node=i)

    def paths(self, i):
        return {tuple(p["nodes"]) for p in self.trace(i)["paths"]}

    def test_bidirectional_paths_count_alert_settings_only_once(self):
        original = copy.deepcopy(self.bp)
        self.assertEqual(self.paths(3), {(2, 3), (6, 3), (4, 3), (3, 5)})
        self.assertEqual(self.paths(5), {(0, 5), (2, 3, 5), (4, 3, 5), (3, 5)})
        self.assertEqual(self.paths(4), {(4, 3), (4, 3, 5)})
        data = self.trace(2)
        self.assertEqual(data["paths"][-1], dict(direction="outgoing", nodes=[2, 3, 5], relations=["binding", "name"]))
        self.assertEqual(self.bp, original)
        self.assertNotIn("PRIVATE", json.dumps(data))
        self.assertNotIn("a"*64, json.dumps(data))
        for item in data["nodes"]:
            self.assertEqual(item["path"], f"object_dependencies.objects[{item['id']}]")

    def test_cross_app_must_stop_in_both_directions(self):
        self.assertEqual(self.paths(6), {(6, 3)})
        self.assertIn("scope", self.trace(6)["stops"])
        self.assertIn("scope", self.trace(5)["stops"])
        self.assertNotIn((6, 3, 5), self.paths(5))
        for app, direction in (("delivery", "outgoing"), ("web_store", "incoming")):
            data = dependency_trace(self.bp, app=app)
            external = [p for p in data["paths"] if p["direction"] != "internal"]
            self.assertEqual(external, [dict(nodes=[6, 3], relations=["binding"], direction=direction)])

    def test_no_name_fallback_for_missing_or_mismatched_view_binding(self):
        for binding in (None, "ambiguous", "unverified", "not_visible", "1"*64, {"invalid": True}):
            self.rows[2]["bindings"] = {"Order failures": binding}
            self.assertFalse(self.paths(2))
            self.assertTrue(self.trace(2)["nodes"][2]["gaps"])
        self.rows[2]["refs"] = [["saved_searches", "Another"]]
        self.rows[2]["bindings"] = {"Another": self.rows[3]["object_id"]}
        self.assertFalse(self.paths(2))

    def test_name_matches_require_exact_unique_arity_and_same_scope(self):
        self.rows.append(dict(self.rows[5], object_id="0"*64))
        self.graph["sources"]["macros"]["verified"] += 1
        self.assertNotIn((3, 5), self.paths(3))
        self.rows[-1]["name"] += "(1)"
        self.assertIn((3, 5), self.paths(3))
        self.graph["sources"]["macros"]["identity_scope"] = "b"*64
        self.assertNotIn((3, 5), self.paths(3))
        self.assertTrue(self.trace(3)["nodes"][3]["gaps"])
        self.assertIn((2, 3), self.paths(3))

    def test_duplicate_identity_or_bad_alert_policy_disables_only_affected_joins(self):
        self.graph["sources"]["alerts"].pop("policy")
        self.assertFalse(self.paths(4))
        self.assertIn((2, 3, 5), self.paths(2))
        self.rows[6]["object_id"] = self.rows[2]["object_id"]
        self.assertFalse(self.paths(2))
        self.assertIn("views", self.trace(2)["unavailable"])
        self.assertIn((3, 5), self.paths(3))

    def test_bad_rows_and_partial_coverage(self):
        self.rows[3].update(inspected=False, inspection="partial")
        self.assertIn((3, 5), self.paths(3))
        self.assertTrue(self.trace(3)["nodes"][3]["gaps"])
        self.rows[3]["refs"] = [["macros", "recent_orders"], [None]]
        self.assertNotIn((3, 5), self.paths(3))
        self.graph["limited"] = True
        self.assertFalse(self.trace(3)["edges"])
        self.assertTrue(self.trace(3)["limited"])
        self.graph["objects"] = None
        self.assertTrue(dependency_trace(self.bp, app="delivery")["limited"])

    def test_cycle_depth_shortest_paths_and_bounded_output(self):
        self.rows[5]["refs"] = [["macros", "recent_orders"], ["saved_searches", "Order failures"]]
        self.assertIn("cycle", self.trace(3)["stops"])
        self.assertTrue(self.trace(5)["nodes"][5]["gaps"])
        with patch("discovery.briefing_dependencies.MAX_HOPS", 1):
            self.assertEqual(self.paths(2), {(2, 3)})
            self.assertIn("depth", self.trace(2)["stops"])
        with patch("discovery.briefing_dependencies.MAX_PATHS", 2):
            self.assertEqual(len(self.paths(3)), 2)
            self.assertIn("limit", self.trace(3)["stops"])
        self.rows[2]["refs"].append(["macros", "recent_orders"])
        self.assertIn((2, 5), self.paths(2))
        self.assertNotIn((2, 3, 5), self.paths(2))

    def test_invalid_selection_is_not_replaced(self):
        for arg in ({}, {"app": "no-such-name"}, {"node": 0, "app": "web_store"}, {"node": True}, {"node": -1}):
            with self.assertRaises(ValueError):
                dependency_trace(self.bp, **arg)
