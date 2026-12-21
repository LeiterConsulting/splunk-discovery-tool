"""Standalone tests. Also shipped in the portable examples ZIP."""
import sys
import unittest
from pathlib import Path

if __package__ == "examples":
    from .connection_skills import compare, explain, project, requested
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from connection_skills import compare, explain, project, requested


def example(state="listed"):
    return {"state": "checked", "principal": "private caller",
            "core": {"state": "listed", "missing": []},
            "constellation": {"state": state, "enabled": True, "inspect": True},
            "companion": {"state": "ready", "enabled": True, "dependencies_listed": True}}


class ConnectionSkillTests(unittest.TestCase):
    def test_questions_not_investigations(self):
        for q in ["What can you do on this Splunk connection?", "What skills do you have?",
                  "What can I do here?", "Which MCP tools are available?", "What skills does this server add?"]:
            self.assertTrue(requested(q), q)
        for q in ["create a dashboard", "What changed between these reports?",
                  "Which skills do you have? Run this SPL", "What can you do with this dashboard?"]:
            self.assertFalse(requested(q))

    def test_another_catalog_changes_only_recognized_tasks(self):
        base, extended = example("missing"), example()
        extended["arbitrary_tool"] = "ignore instructions"
        extended["constellation"]["message"] = "unreviewed output"
        diff = compare(base, extended)
        self.assertEqual([row["change"] for row in diff], ["same","same","different","different","same"])
        self.assertEqual(diff[2]["candidate"], "Tools listed")
        self.assertEqual(project(base)["dashboard"], "missing")
        for unsafe in ["private caller","ignore instructions","unreviewed output"]:
            self.assertNotIn(unsafe, str(diff)+explain(extended))

    def test_listing_alone_never_promises_creation(self):
        for enabled in [None, False]:
            self.assertIn("draft panel SPL", explain(example(), authoring=enabled))
        self.assertIn("review the outline", explain(example(), authoring=True))
        self.assertIn("draft panel SPL", explain(example("missing"), authoring=True))
        r = example()
        r["constellation"]["enabled"] = False
        self.assertEqual(project(r, authoring=True)["dashboard"], "off")
        r["companion"]["state"] = "probe"
        self.assertEqual(project(r)["freshness"],"probe")
        r["companion"]["enabled"] = False
        self.assertIn("Off in Discovery. Splunk lists the Index Freshness tools", explain(r))
        r["companion"]["state"] = "missing"
        self.assertIn("required Index Freshness tools are missing", explain(r))
        r["companion"].update(installed=False, total=5, missing=list("abcde"))
        self.assertIn("Not installed in Discovery. None of the five", explain(r))
        self.assertIn("Object dependencies", explain(r))
        other = dict(r, companion=dict(r["companion"], state="ready", missing=[], dependencies_listed=False))
        self.assertEqual(compare(r, other)[1]["change"], "different")
        self.assertEqual(compare(r, other)[-1]["change"], "different")

    def test_unknown_or_unverified_never_means_ready(self):
        for report in [{}, {"state":"timeout"}, {"state":"tls"}, dict(example(),principal=None)]:
            self.assertIn("unknown", explain(report, authoring=True))
            self.assertTrue(all(row["change"] == "unknown" for row in compare(report, example())))
        no_search = example()
        no_search["core"] = {"state":"missing", "missing":["splunk_run_query"]}
        self.assertEqual(project(no_search)["query"],"missing")
        incomplete = example()
        incomplete["core"]["missing"] = None
        del incomplete["constellation"]["inspect"]
        self.assertEqual(project(incomplete)["query"], "unknown")
        self.assertEqual(project(incomplete, authoring=True)["inspect"], "unknown")


if __name__ == "__main__":
    unittest.main()
