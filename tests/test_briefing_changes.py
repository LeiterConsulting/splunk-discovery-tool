"""Known edits, coverage transitions and one-sided records in two synthetic environments."""
import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from discovery.briefing_changes import compare_environment
from discovery.companion_objects import _digest
from discovery import alerts


def fixture(later=False):
    scope = "a"*64
    receipt = dict(status="ok", truncated=False, tool="splunk_get_knowledge_objects")
    apps = [dict(name="web_store", version="2.2" if later else "2.1", label="Web store"),
            dict(name="delivery", version="1.1" if later else None),
            dict(name="platform_metrics", version="1.0", visible=True),
            dict(name="ops_review" if later else "legacy_console", version="1.0")]
    if later:
        apps.reverse()

    def item(kind, name, code, **kw):
        return dict(kind=kind, name=name, app="web_store", object_id=code*64,
                    **{"disabled": False, "inspected": True, "refs": [], **kw})

    search = item("saved_searches", "Order failures", "b", disabled=later, refs=[["index", "orders"]])
    candidate = dict(search, kind="alerts", object_id=_digest([scope, "alerts", search["object_id"]]),
                     alert_flags=dict(scheduled=True, tracked=True, condition=later, threshold=False))
    rows = [
        item("views", "Checkout health", "c", refs=[["index", "orders" if later else "web"]]),
        item("views", "Payment trends", "d", inspected=later, refs=[["index", "payments"]] if later else []),
        item("views", "Order health", "e", refs=[["saved_searches", search["name"]]],
             **({"bindings": {search["name"]: search["object_id"]}} if later else {})),
        search, candidate,
        item("macros", "recent_orders", "f", refs=[["index", "sales" if later else "orders"]]),
    ]
    if later:
        rows.reverse()
    sources = {kind: dict(status="ok", verified=sum(o["kind"] == kind for o in rows), identity_scope=scope)
               for kind in ("views", "macros", "alerts", "saved_searches")}
    sources["alerts"]["policy"] = alerts.POLICY
    return dict(overview=dict(total_apps=len(apps), splunk_version="10.1.1" if later else "10.1.0",
                              splunk_build="123", authenticated_user="operator", authenticated_user_roles=["a", "b"]),
                environment_profile=dict(installed_apps=dict(receipt, items=apps)),
                discovery_step_status=dict(installed_apps=dict(receipt, rows=len(apps)),
                                           platform_info=dict(receipt, tool="splunk_get_info", rows=1)),
                object_dependencies=dict(objects=rows, sources=sources, limited=False))


class ChangesTests(unittest.TestCase):
    def setUp(self):
        self.a, self.b = fixture(), fixture(True)
        self.graph = self.b["object_dependencies"]
        self.views = self.graph["sources"]["views"]
        self.rows = self.graph["objects"]

    def groups(self):
        return {g["kind"]: g for g in compare_environment(self.a, self.b)["groups"]}

    def test_changes_by_identity_and_paths_not_position(self):
        before = copy.deepcopy(self.a)
        groups = self.groups()
        self.assertEqual(self.a, before)
        self.assertEqual(len(groups), 6)
        for group in groups.values():
            self.assertFalse(group["reason"])
            self.assertEqual(group["counts"]["changed"], 1)
            self.assertEqual(sum(group["counts"].values()), len(group["rows"]))
        self.assertEqual(groups["apps"]["counts"], dict(changed=1, coverage=1, same=1, earlier_only=1, later_only=1))
        app = groups["apps"]["rows"][0]
        self.assertEqual(app["paths"], ["environment_profile.installed_apps.items[0]",
                                        "environment_profile.installed_apps.items[3]"])
        self.assertEqual(app["changes"], [dict(field="Version", before="2.1", after="2.2")])
        self.assertEqual(groups["views"]["rows"][0]["paths"],
                         ["object_dependencies.objects[0]", "object_dependencies.objects[5]"])
        self.assertEqual(groups["views"]["counts"]["coverage"], 2)
        self.assertEqual(groups["macros"]["rows"][0]["changes"][0]["after"], "index · sales")
        self.assertEqual([d["field"] for d in groups["alerts"]["rows"][0]["changes"]],
                         ["Disabled", "Condition present"])
        self.assertEqual(groups["platform"]["rows"][0]["changes"][0]["after"], "10.1.1")

    def test_same_name_different_identity_is_never_an_edit(self):
        self.rows[-1]["object_id"] = "1"*64
        group = self.groups()["views"]
        self.assertEqual(group["counts"], dict(earlier_only=1, later_only=1, changed=0, coverage=2, same=0))
        self.assertTrue(all(None in row["paths"] for row in group["rows"][:2]))

    def test_duplicate_names_with_distinct_ids_stay_distinct(self):
        for bp in (self.a, self.b):
            graph = bp["object_dependencies"]
            graph["objects"].append(dict(graph["objects"][0 if bp is self.a else -1], object_id="0"*64, refs=[]))
            graph["sources"]["views"]["verified"] += 1
        self.assertEqual(self.groups()["views"]["counts"]["same"], 1)
        self.rows[-1]["object_id"] = "c"*64
        self.assertTrue(self.groups()["views"]["reason"])

    def test_missing_conflicting_or_incomplete_source_blocks_only_its_kind(self):
        for change in (dict(status="error"), dict(verified=2), dict(identity_scope="b"*64),
                       dict(verified=True), dict(truncated=True), dict(partial=True)):
            saved = self.views.copy()
            self.views.update(change)
            groups = self.groups()
            self.assertTrue(groups["views"]["reason"])
            self.assertEqual(groups["views"]["rows"], [])
            self.assertFalse(groups["apps"]["reason"])
            self.views.clear()
            self.views.update(saved)
        self.rows[-1]["app"] = "renamed"
        self.assertIn("conflicting", self.groups()["views"]["reason"])

    def test_policy_change_or_wrong_parent_disables_alert_count_comparison(self):
        saved = self.graph["sources"]["alerts"].pop("policy")
        self.assertTrue(self.groups()["alerts"]["reason"])
        self.graph["sources"]["alerts"]["policy"] = saved
        self.rows[1]["object_id"] = "9"*64
        self.assertTrue(self.groups()["alerts"]["reason"])
        self.assertFalse(self.groups()["saved_searches"]["reason"])

    def test_independent_fields_survive_missing_reference_evidence(self):
        self.rows[-1].update(inspected=False, inspection="partial", disabled=True)
        item = self.groups()["views"]["rows"][0]
        self.assertTrue(item["gaps"])
        self.assertEqual(item["changes"], [dict(field="Disabled", before="No", after="Yes")])

    def test_changed_collection_never_confirms_hidden_edits(self):
        for bad in (dict(inspection="limited"), dict(reason="missing"), dict(refs=[["unknown","dynamic scope"]]),
                    dict(refs=[["unexpected","test"]]), dict(refs="malformed")):
            row = self.rows[-1]
            old = row.copy()
            row.update(bad)
            self.assertEqual(self.groups()["views"]["counts"]["changed"], 0)
            row.clear()
            row.update(old)
        self.graph["limited"] = True
        self.assertTrue(self.groups()["views"]["reason"])

    def test_invalid_or_unmatched_caller_blocks_comparison(self):
        self.b["overview"]["authenticated_user_roles"].reverse()
        self.assertFalse(self.groups()["apps"]["reason"])
        self.b["overview"]["authenticated_user_roles"].append("admin")
        self.assertTrue(all(g["reason"] for g in self.groups().values()))
        self.b["overview"].update(authenticated_user_roles=["a", "b"], authenticated_user="other")
        self.assertTrue(all(g["reason"] for g in self.groups().values()))

    def test_legacy_or_missing_category_and_ambiguous_install(self):
        self.a.pop("object_dependencies")
        self.assertTrue(self.groups()["alerts"]["reason"])
        self.assertFalse(self.groups()["apps"]["reason"])
        apps = self.b["environment_profile"]["installed_apps"]["items"]
        apps[1]["name"] = apps[0]["name"].upper()
        self.assertTrue(self.groups()["apps"]["reason"])

    def test_no_assumed_app_state_and_no_secret_fields(self):
        self.b["environment_profile"]["installed_apps"]["items"][1].update(disabled=True, author="PRIVATE")
        self.rows[-1].update(search="PRIVATE", owner="PRIVATE", description="PRIVATE")
        groups = self.groups()
        self.assertEqual(groups["apps"]["counts"]["same"], 1)
        for term in ("PRIVATE", "operator", "b"*64, "identity_scope", "object_id"):
            self.assertNotIn(term, json.dumps(groups))

    def test_incomplete_or_mismatched_application_counts(self):
        step = self.b["discovery_step_status"]["installed_apps"]
        for override in (dict(truncated=True), dict(rows=3), dict(status="error"), dict(tool="different"),
                         dict(rows_confirmed=False)):
            before = step.copy()
            step.update(override)
            self.assertTrue(self.groups()["apps"]["reason"])
            step.clear()
            step.update(before)
        self.b["overview"]["count_display"] = {"apps": "≥4"}
        self.assertTrue(self.groups()["apps"]["reason"])

    def test_matching_fields_are_order_independent_and_missing_versions_are_gaps(self):
        self.b = copy.deepcopy(self.a)
        self.b["object_dependencies"]["objects"].reverse()
        self.b["environment_profile"].update(splunk_version="8.2")
        groups = self.groups()
        self.assertFalse(any(g["counts"]["changed"] for g in groups.values()))
        self.assertEqual(groups["apps"]["counts"]["coverage"], 1)
        self.assertEqual(groups["platform"]["counts"]["coverage"], 1)
