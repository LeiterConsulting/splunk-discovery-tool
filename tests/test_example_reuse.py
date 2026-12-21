"""Check that the portable examples agree with Discovery and need no Discovery install."""

import io
import json
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from capabilities.tools import dashboards
from examples.fixture import load_example
from examples.recipes.catalog import recipe
from examples.web_traffic import BUNDLE
from mcp_tool_args import adapt_tool_arguments
from tools.package_examples import build_kit
from workbench import modules
from workbench.environment import inspect_report


class ReuseTests(unittest.TestCase):
    def test_tool_calls_fit_the_listed_contracts(self):
        schemas = {t["name"]: t["inputSchema"] for page in recipe(1)["pages"]
                   for t in page["response"]["result"]["tools"]}
        for number in (2, 3, 9):
            params = recipe(number)["request"]["params"]
            args = params["arguments"]
            self.assertEqual(adapt_tool_arguments(args, schemas[params["name"]]), (args, []))

    def test_consumer_review_runs_in_the_real_module_engine(self):
        manifest = modules.parse(json.dumps(recipe(8)))
        view = inspect_report(load_example(BUNDLE).inputs["report"])
        view["history"] = [{"report": "synthetic.json"}]
        result = modules.execute(*manifest, {"scope": "web_demo"}, view)
        self.assertEqual(result["warnings"], [])
        summary, objects = result["outputs"]
        self.assertEqual(summary["rows"], [{"objects": 3, "unresolved": 0, "indexes": 1}])
        self.assertEqual(sorted(row["name"] for row in objects["rows"]),
                         ["Error watch", "Request volume", "Web health"])

    def test_constellation_inspection_and_plan_match_the_current_contract(self):
        plan = recipe(10)
        params = plan["inspection_request"]["params"]
        self.assertEqual(params["name"], dashboards.INSPECT_TOOL)
        self.assertEqual(set(params["arguments"]), set(dashboards.TOOL_ARGUMENTS[dashboards.INSPECT_TOOL]))
        scope = dashboards.normalize_inspection_scope(json.loads(params["arguments"]["scope_json"]))
        brief = dashboards.normalize_brief(plan["proposed_brief"])
        self.assertEqual(brief, plan["proposed_brief"])
        self.assertEqual(scope, {key: brief[key] for key in ("source", "time_range")})
        self.assertEqual(scope["source"]["query"], recipe(2)["request"]["params"]["arguments"]["query"])
        profile = dashboards.normalize_source_profile(plan["simulated_profile"], scope)
        self.assertEqual(profile["status"], "observed")
        self.assertEqual(profile["sample"]["completion"], "complete")
        self.assertEqual([field["numeric"] for field in profile["fields"]], [0, 3, 3])

    def test_kit_is_reproducible_attributed_and_self_contained(self):
        data = build_kit()
        self.assertEqual(data, build_kit())
        with tempfile.TemporaryDirectory() as folder, zipfile.ZipFile(io.BytesIO(data)) as kit:
            self.assertIsNone(kit.testzip())
            self.assertEqual(kit.read("LICENSE").decode(), (ROOT / "LICENSE").read_text(encoding="utf-8"))
            self.assertEqual(len(kit.namelist()), len(set(kit.namelist())))
            for name in kit.namelist():
                self.assertTrue(name in {"README.md", "LICENSE", "show-how-it-works.html"} or
                                name.startswith(("examples/fixtures/", "examples/guide/", "examples/recipes/")) or
                                re.fullmatch(r"examples/[a-z_]+\.py", name), name)
                self.assertFalse(any(p.startswith(".") or p == "__pycache__" for p in Path(name).parts))
            kit.extractall(folder)
            root = Path(folder).resolve()
            for doc in root.rglob("*.md"):
                for link in re.findall(r"\]\(([^)]+)\)", doc.read_text(encoding="utf-8")):
                    target = (doc.parent / link).resolve()
                    self.assertTrue(target.is_relative_to(root) and target.is_file(), link)
            script = textwrap.dedent("""
                import contextlib, io, json, runpy, sys, unittest
                from pathlib import Path
                def guard(event, args):
                    if event.startswith(("socket.", "http.client.", "urllib.", "subprocess.", "os.system")):
                        raise RuntimeError("Unexpected external call: " + event)
                sys.addaudithook(guard)
                sys.path.insert(0, ".")
                from examples.walkthrough import render
                assert render() == Path("show-how-it-works.html").read_text(encoding="utf-8")
                for number in range(1, 13):
                    sys.argv = ["examples.recipes", str(number)]
                    with contextlib.redirect_stdout(io.StringIO()) as output:
                        runpy.run_module("examples.recipes", run_name="__main__")
                    if number in (7, 12):
                        assert output.getvalue().startswith("<!doctype html>")
                    else:
                        assert json.loads(output.getvalue())
                tests = unittest.defaultTestLoader.loadTestsFromNames(
                    ["examples.recipes.test_recipes", "examples.recipes.test_burst", "examples.test_connection_skills"])
                result = unittest.TextTestRunner().run(tests)
                assert result.testsRun == 20 and result.wasSuccessful()
            """)
            result = subprocess.run([sys.executable, "-ISB", "-X", "utf8", "-c", script], cwd=root,
                                    capture_output=True, timeout=30, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
