"""Offline contracts for the public examples. Uses only the standard library."""

import json
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from collections import Counter
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from examples.challenges import FIXTURES, challenges, replay
from examples.fixture import load_example
from examples.investigation import investigations
from examples.walkthrough import impact_example, render
from examples.web_traffic import BUNDLE, run
from workbench.environment import capture, inspect_report


class ExampleFormatTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.folder = Path(scratch.name)
        self.manifest = {
            "apiVersion": "discovery.example/v1",
            "id": "tiny",
            "version": "1.0.0",
            "title": "Count colors",
            "mode": "offline",
            "synthetic": True,
            "workflows": {"investigate": "How many colors?"},
            "inputs": {"colors": "colors.csv"},
            "expected": "answers.json",
        }
        self.write("colors.csv", "color\nred\nblue\n")
        self.write("answers.json", '{"investigate":{"count":2}}')

    def write(self, name, contents):
        (self.folder / name).write_text(contents, encoding="utf-8")

    def load(self, **changes):
        self.write("manifest.json", json.dumps({**self.manifest, **changes}))
        return load_example(self.folder)

    def test_reuse_with_a_single_workflow_and_different_inputs(self):
        bundle = self.load()
        bundle.verify({"investigate": {"count": len(bundle.inputs["colors"])}})
        for invalid in ({}, {"investigate": {"count": 1}}, {**bundle.expected, "create": {}}):
            with self.assertRaises(ValueError):
                bundle.verify(invalid)

    def test_reject_unsupported_manifests(self):
        for change in (
            {"apiVersion": "discovery.example/v2"},
            {"version": "1"},
            {"mode": "live"},
            {"synthetic": 1},
            {"command": "foo"},
            {"workflows": {"investigate": ""}},
            {"workflows": {"discover": "What?"}},
            {"expected": "colors.csv"},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.load(**change)

    def test_inputs_are_data_files_in_the_bundle(self):
        for path in (
            "../colors.csv",
            "nested/colors.csv",
            "/colors.csv",
            "https://invalid/colors.csv",
            "code.py",
            "manifest.json",
            "answers.json",
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.load(inputs={"colors": path})

    def test_reject_link_to_another_file(self):
        try:
            (self.folder / "link.csv").symlink_to("colors.csv")
        except OSError as exc:
            self.skipTest(f"Symlinks unavailable: {exc}")
        with self.assertRaisesRegex(ValueError, "regular file"):
            self.load(inputs={"colors": "link.csv"})

    def test_reject_ambiguous_csv_or_json(self):
        for contents in ("color,color\nred,blue\n", "color\nred,blue\n", "color,size\nred\n"):
            self.write("colors.csv", contents)
            with self.assertRaises(ValueError):
                self.load()
        self.write("colors.csv", "color\nred\nblue\n")
        for contents in ('{"investigate":1,"investigate":2}', '{"investigate":NaN}'):
            self.write("answers.json", contents)
            with self.assertRaises(ValueError):
                self.load()


class InvestigationChallengeTests(unittest.TestCase):
    def test_synthetic_impact_matches_workbench_without_inheriting_a_parent_run(self):
        sample = impact_example()
        rows = inspect_report(sample["report"], include_impact=True)["objects"]
        consumers = [row for row in rows if row["kind"] in {"saved_searches", "views"}
                     and ("web_demo" in row["direct"] or "web_demo" in row["via"])]
        answers = sample["answers"]
        self.assertEqual(len(consumers), 4)
        self.assertEqual([r["name"] for r in consumers if "web_demo" in r["direct"]], answers["direct"])
        for kind in ("macro", "other"):
            self.assertEqual([r["name"] for r in consumers if kind in r["impact"]["paths"].get("web_demo", {})],
                             answers[kind])
        self.assertEqual([r["name"] for r in consumers if r["disabled"]], answers["disabled"])
        self.assertEqual([r["name"] for r in consumers if not r["impact"]["owner"]], answers["unknown_owner"])
        self.assertEqual({r["name"]:r["impact"]["execution"].replace("+00:00", "Z")
                          for r in consumers if r["impact"]["execution"]}, answers["executions"])
        self.assertEqual([r["name"] for r in rows if r["impact"]["definition"] == "uninspected"], answers["uninspected"])

    def setUp(self):
        self.cases = challenges()

    def test_ten_bounded_pairs_with_matching_ids(self):
        ids = set()
        for slug, case in self.cases.items():
            for exchange in case["exchanges"]:
                request, response = exchange["request"], exchange["response"]
                self.assertEqual(request["id"], slug + "-" + exchange["id"])
                self.assertNotIn(request["id"], ids)
                ids.add(request["id"])
                self.assertEqual(response["id"], request["id"])
                self.assertEqual(request["method"], "tools/call")
                self.assertEqual(request["params"]["name"], "splunk_run_query")
                args = request["params"]["arguments"]
                start, end = int(args["earliest_time"]), int(args["latest_time"])
                self.assertIn(end - start, (3600, 86400))
                self.assertGreaterEqual(exchange["observed_at"], end)
                self.assertLessEqual(args["row_limit"], 100)
                self.assertFalse(response["result"]["isError"])
                content = response["result"]["structuredContent"]
                self.assertEqual(content["status_code"], 200)
                self.assertLessEqual(len(content["results"]), args["row_limit"])
                self.assertEqual(content.get("truncated", False), exchange["id"] == "limited")
        self.assertEqual(len(ids), 10)

    def test_rank_removal_and_explicit_scope(self):
        checks = self.cases["missing-index"]["exchanges"]
        rank, scope, direct = [e["request"]["params"]["arguments"] for e in checks]
        self.assertEqual(rank, {**scope, "query": scope["query"] + " | head 2"})
        self.assertIn("index=*", scope["query"])
        self.assertEqual(direct["query"], "| tstats count as event_count where index=_internal")
        self.assertEqual({e["observed_at"] for e in checks}, {1767265560})
        top, full, named = [e["response"]["result"]["structuredContent"]["results"] for e in checks]
        self.assertEqual(full, top + [{"index": "jobs_demo", "count": 12}])
        self.assertEqual(named, [{"event_count": 240}])

    def test_same_window_different_observations_and_exclusive_end(self):
        first, repeat, late = self.cases["changing-count"]["exchanges"]
        self.assertEqual(first["request"]["params"], repeat["request"]["params"])
        self.assertEqual(repeat["observed_at"] - first["observed_at"], 300)
        self.assertIn("_indextime > 1767265260 AND _indextime <= 1767265560", late["request"]["params"]["arguments"]["query"])
        example = load_example(FIXTURES / "changing-count")
        boundary = example.inputs["activity"][-1]
        self.assertEqual(boundary["_time"], first["request"]["params"]["arguments"]["latest_time"])
        boundary["events"] = "1500"
        replay(example)
        example.inputs["activity"][1]["_indextime"] = str(first["observed_at"])
        with self.assertRaisesRegex(ValueError, "result differs"):
            replay(example)

    def test_partial_hours_are_neither_gaps_nor_explicit_zero(self):
        day, limited, full, gap = self.cases["hidden-outage"]["exchanges"]
        self.assertEqual(limited["request"]["params"]["arguments"],
                         {**full["request"]["params"]["arguments"], "row_limit": 6})
        partial = limited["response"]["result"]["structuredContent"]
        rows = full["response"]["result"]["structuredContent"]["results"]
        self.assertEqual(partial["total_rows"], len(rows))
        self.assertEqual(partial["results"], rows[:6])
        self.assertEqual(sum(row["event_count"] for row in rows), 1380)
        self.assertEqual(day["response"]["result"]["structuredContent"]["results"], [{"event_count": 1380}])
        start = 1767225600
        self.assertEqual(set(range(start, start + 86400, 3600)) - {r["_time"] for r in rows}, {start + 14 * 3600})
        args = gap["request"]["params"]["arguments"]
        self.assertEqual((int(args["earliest_time"]), int(args["latest_time"])), (start + 14*3600, start + 15*3600))
        self.assertEqual(gap["response"]["result"]["structuredContent"]["results"], [{"event_count": 0}])

    def test_refuse_inconsistent_exercises_and_results(self):
        for fault in ("invalid batch", "data", "order", "answers", "expected"):
            example = load_example(FIXTURES / "hidden-outage")
            if fault == "invalid batch":
                example.inputs["activity"][0]["_indextime"] = "0"
            elif fault == "data":
                example.inputs["activity"][0]["events"] = "61"
            elif fault == "order":
                example.inputs["lesson"]["checks"].reverse()
            elif fault == "answers":
                example.inputs["lesson"]["choices"][0]["hint"] = ""
            else:
                example.expected["investigate"]["checks"]["gap"]["results"][0]["event_count"] = False
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                replay(example)


class WebTrafficTests(unittest.TestCase):
    def setUp(self):
        self.example = load_example(BUNDLE)

    def test_portable_page_matches_the_current_verified_example(self):
        shipped = ROOT / "src" / "static" / "show-how-it-works.html"
        self.assertEqual(shipped.read_text(encoding="utf-8"), render())

    def test_investigations_use_exact_windows_and_known_counts(self):
        original = deepcopy(self.example.inputs)
        cases = investigations(self.example)
        self.assertEqual(self.example.inputs, original)
        self.assertEqual(len(cases), 12)
        self.assertEqual(cases["service-hour"]["request"], original["request"])
        self.assertEqual(cases["service-hour"]["response"], original["response"])
        start = 1767261600
        ids = set()
        for window, offset, duration, counts, errors in (
            ("hour", 0, 3600, [(40, 2), (20, 1), (60, 6)], [4, 1, 1, 3]),
            ("first", 0, 1800, [(20, 1), (10, 0), (30, 4)], [4, 1]),
            ("last", 1800, 1800, [(20, 1), (10, 1), (30, 2)], [1, 3]),
        ):
            for mode in ("service", "rate", "time", "limited"):
                case = cases[f"{mode}-{window}"]
                req, reply = case["request"], case["response"]
                self.assertNotIn(req["id"], ids)
                self.assertEqual(reply["id"], req["id"])
                ids.add(req["id"])
                args = req["params"]["arguments"]
                self.assertEqual(req["params"]["name"], "splunk_run_query")
                self.assertEqual(int(args["earliest_time"]), start + offset)
                self.assertEqual(int(args["latest_time"]), start + offset + duration)
                self.assertEqual(args["row_limit"], 2 if mode == "limited" else 100)
                content = reply["result"]["structuredContent"]
                rows = content["results"]
                self.assertEqual(content.get("truncated", False), mode == "limited")
                if mode == "limited":
                    self.assertEqual(content["total_rows"], 3)
                if mode == "time":
                    self.assertIn("bin _time span=15m", args["query"])
                    expected = [
                        {"_time": start + offset + i * 900, "requests": 30, "failures": failures}
                        for i, failures in enumerate(errors)
                    ]
                else:
                    expected = []
                    for name, (volume, failures) in zip(("cart", "catalog", "checkout"), counts):
                        row = {"service": name, "requests": volume, "failures": failures}
                        if mode == "rate":
                            self.assertIn("eval failure_pct=", args["query"])
                            row["failure_pct"] = round(100 * failures / volume, 2)
                        expected.append(row)
                self.assertEqual(case["groups"], len(expected))
                self.assertEqual(rows, expected[:args["row_limit"]])

    def test_lesson_rejects_shifted_groups_even_when_the_total_is_unchanged(self):
        self.example.inputs["request"]["params"]["arguments"]["earliest_time"] = "1767261601"
        with self.assertRaisesRegex(ValueError, "aligned"):
            investigations(self.example)

    def test_page_build_rejects_drift_before_embedding_the_example(self):
        self.example.inputs["response"]["result"]["structuredContent"]["results"].pop()
        with patch("examples.walkthrough.load_example", return_value=self.example):
            with self.assertRaisesRegex(ValueError, "MCP response"):
                render()

    def test_reproduce_every_event_from_the_synthetic_recipe(self):
        services = ("checkout", "cart", "checkout", "catalog", "checkout", "cart")
        errors = {"checkout": {3, 11, 14, 30, 48, 57}, "cart": {8, 34}, "catalog": {15}}
        seen = Counter()
        for offset, service in enumerate(services * 20):
            seen[service] += 1
            self.assertEqual(
                self.example.inputs["events"][offset],
                {
                    "_time": str(1767261600 + 30 * offset),
                    "index": "web_demo",
                    "service": service,
                    "is_error": "1" if seen[service] in errors[service] else "0",
                },
            )

    def test_grouped_totals_and_panel_values(self):
        result = run(self.example)
        data = result["investigate"]
        self.assertEqual(len(self.example.inputs["events"]), 120)
        self.assertEqual(len(data["rows"]), 3)
        self.assertEqual((data["requests"], data["failures"], data["failure_rate_pct"]), (120, 9, 7.5))
        self.assertIs(result["create"]["preview_only"], True)
        requests, failures, counts, rates = result["create"]["panels"]
        self.assertEqual((requests["value"], failures["value"]), (120, 9))
        self.assertEqual(counts["values"], {"checkout": 6, "cart": 2, "catalog": 1})
        self.assertEqual(rates["values"], {"checkout": 10, "cart": 5, "catalog": 5})

    def test_discovery_derives_the_same_graph_from_the_original_definitions(self):
        report = self.example.inputs["report"]
        graph = capture(report["finding_ledger"])
        self.assertEqual(json.loads(json.dumps(graph)), report["object_dependencies"])
        observed = inspect_report({**report, "object_dependencies": graph})
        self.assertEqual(observed["warnings"], [])
        refs = run(self.example)["discover"]
        direct = sorted(o["name"] for o in observed["objects"] if refs["index"] in o["direct"])
        via = [
            {"name": o["name"], "via": o["via"][refs["index"]]}
            for o in observed["objects"]
            if refs["index"] in o["via"]
        ]
        self.assertEqual(direct, refs["direct"])
        self.assertEqual(via, refs["inferred"])

    def test_reject_unverified_or_ambiguous_paths(self):
        for case in ("disabled", "inaccessible", "ambiguous", "missing", "other app", "limited", "truncated"):
            with self.subTest(case=case):
                example = deepcopy(self.example)
                report = example.inputs["report"]
                graph = report["object_dependencies"]
                objects = graph["objects"]
                if case == "disabled":
                    objects[0]["disabled"] = True
                elif case == "inaccessible":
                    objects[2]["inspected"] = False
                elif case == "ambiguous":
                    objects.append(objects[0])
                elif case == "missing":
                    objects.pop(0)
                elif case == "other app":
                    objects[0]["app"] = "other"
                elif case == "limited":
                    graph["limited"] = True
                elif case == "truncated":
                    report["discovery_step_status"]["knowledge_objects:views"]["truncated"] = True
                with self.assertRaisesRegex(ValueError, "enabled|Ambiguous|Unresolved|complete"):
                    run(example)

    def test_event_scope_and_fields(self):
        for field, value in (
            ("_time", "1767261599"),
            ("_time", "1767265200"),
            ("index", "other"),
            ("is_error", "2"),
            ("service", ""),
        ):
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, "Event|event"):
                example = deepcopy(self.example)
                example.inputs["events"][0][field] = value
                run(example)

    def test_only_the_bounded_example_request_is_accepted(self):
        for change in (
            {"query": "different query"},
            {"earliest_time": "-24h"},
            {"latest_time": "1767265201"},
            {"latest_time": "1767261600"},
            {"row_limit": 3},
            {"row_limit": 101},
            {"row_limit": False},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                example = deepcopy(self.example)
                example.inputs["request"]["params"]["arguments"].update(change)
                run(example)

    def test_drift_in_events_or_sample_reply_is_detected_before_comparing_answers(self):
        for case in ("event", "id", "error", "missing row", "boolean count", "partial"):
            with self.subTest(case=case):
                example = deepcopy(self.example)
                reply = example.inputs["response"]
                content = reply["result"]["structuredContent"]
                if case == "event":
                    example.inputs["events"][0]["is_error"] = "1"
                elif case == "id":
                    reply["id"] = "another-request"
                elif case == "error":
                    reply["result"]["isError"] = True
                elif case == "missing row":
                    content["results"].pop()
                elif case == "boolean count":
                    content["results"][1]["failures"] = True
                elif case == "partial":
                    content["partial"] = True
                with self.assertRaisesRegex(ValueError, "MCP response"):
                    run(example)

    def test_expected_answers_are_checks_only(self):
        self.example.expected["create"]["panels"][0]["value"] = 3
        with self.assertRaisesRegex(ValueError, "create: result differs"):
            run(self.example)

    def test_standalone_cli_without_installed_packages_or_external_calls(self):
        # Run a copy with no checkout or site packages on the interpreter path.
        script = textwrap.dedent("""
            import runpy, sys
            def guard(event, args):
                if event.startswith(("socket.", "http.client.", "urllib.", "subprocess.", "os.system")):
                    raise RuntimeError("Unexpected external call: " + event)
            sys.addaudithook(guard)
            sys.path.insert(0, ".")
            sys.argv = ["examples.web_traffic", "--json"]
            runpy.run_module("examples.web_traffic", run_name="__main__")
        """)
        with tempfile.TemporaryDirectory() as temp:
            shutil.copytree(
                ROOT / "examples", Path(temp) / "examples", ignore=shutil.ignore_patterns("__pycache__")
            )
            result = subprocess.run(
                [sys.executable, "-ISB", "-c", script], cwd=temp, capture_output=True, text=True, timeout=15
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), self.example.expected)

            # Simulate a Windows pipe even on UTF-8 hosts. Read the bytes as a JSON consumer would.
            standalone = 'import sys; sys.stdout.reconfigure(encoding="cp1252")\n' + script.replace(
                "examples.web_traffic", "examples.challenges"
            )
            result = subprocess.run(
                [sys.executable, "-ISB", "-c", standalone], cwd=temp, capture_output=True, timeout=15
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), challenges())

            expected = Path(temp) / BUNDLE.relative_to(ROOT) / "expected-results.json"
            self.example.expected["investigate"]["requests"] = 3
            expected.write_text(json.dumps(self.example.expected), encoding="utf-8")
            failure = subprocess.run(
                [sys.executable, "-ISB", "-c", script], cwd=temp, capture_output=True, text=True, timeout=15
            )
            self.assertEqual(failure.returncode, 1)
            self.assertIn("investigate: result differs", failure.stderr)
            self.assertEqual(failure.stdout, "")
