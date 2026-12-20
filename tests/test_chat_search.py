"""Search evidence follows the executed MCP request, never a model suggestion."""

import asyncio
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import chat_search
from mcp_tool_args import adapt_tool_arguments


class SearchEvidenceTests(unittest.TestCase):
    def test_only_adapted_bounds_and_counts_survive(self):
        schema = {"type": "object", "properties": {
            "query": {}, "earliest": {}, "latest": {}, "count": {"type": "integer", "maximum": 2},
            "extra": {},
        }}
        args, _ = adapt_tool_arguments({
            "query": "index=test", "earliest_time": "-1h@h", "latest_time": "now",
            "row_limit": 300, "extra": "private",
        }, schema)
        with chat_search.capture() as turn:
            chat_search.attempt("run_splunk_query", args)
            chat_search.received({"result": {"structuredContent": {"results": [{"name": "private"}, {}]}}})
        self.assertEqual(chat_search.for_reply(turn, {"spl_query": "index=test"}), {
            "tool": "run_splunk_query", "bounds": {"earliest": "-1h@h", "latest": "now", "count": 2},
            "rows": 2, "state": "at_limit",
        })
        for reply in ({"spl_query": "different"}, {"spl_in_text": "index=test"},
                      {"report_timestamp": "20260101_100000", "spl_query": "index=test"}):
            self.assertIsNone(chat_search.for_reply(turn, reply))

    def test_coverage_requires_more_than_a_successful_reply(self):
        for data, expected in (
            ({"results": []}, "empty"), ({"results": [{}], "truncated": True}, "partial"),
            ({"results": [], "preview": True}, "partial"), ({"results": [], "total_rows": 5}, "partial"),
            ({"content": "private"}, "unconfirmed"), ({"results": [], "status_code": 403}, "unconfirmed"),
        ):
            with self.subTest(data=data), chat_search.capture() as turn:
                chat_search.attempt("splunk_run_query", {"query": "a", "earliest": "private", "limit": True})
                chat_search.received({"result": {"structuredContent": data}})
                self.assertEqual(turn[-1]["state"], expected)
                self.assertEqual(turn[-1]["bounds"], {})

    def test_blocked_and_retried_do_not_reuse_the_previous_result(self):
        with chat_search.capture() as turn:
            chat_search.attempt("splunk_run_query", {"query": "a", "count": 10})
            chat_search.received({"result": {"results": [{}]}})
            chat_search.attempt("run_splunk_query", {"query": "a"})
            self.assertEqual(turn[-1]["state"], "unconfirmed")
            self.assertNotIn("rows", turn[-1])
            chat_search.attempt("splunk_run_query", {"query": "b", "limit": 1}, blocked=True)
            self.assertIsNone(chat_search.for_reply(turn, {"spl_query": "a"}))
            self.assertEqual(turn[-1]["state"], "blocked")
            self.assertFalse(turn[-1]["bounds"])

    def test_steps_keep_dispatch_order_and_exclude_unrelated_calls_and_rows(self):
        with chat_search.capture() as turn:
            day = chat_search.attempt("splunk_run_query", {"query": "index=a", "earliest": "-24h"})
            chat_search.attempt("splunk_run_query", {"query": "not exposed to the user"})
            week = chat_search.attempt("splunk_run_query", {"query": "index=b", "earliest": "-7d"})
            chat_search.received({"result": {"results": [{"raw": "private"}]}}, week)
            chat_search.received({"result": {"results": [], "total_rows": "4"}}, day)
        reply = {"spl_query": "index=b", "tool_calls": [{"args": {"query": "index=a"}}]}
        steps = chat_search.steps_for_reply(turn, reply, ["-24h"])
        self.assertEqual([(s["query"], s["state"]) for s in steps], [("index=a", "partial"), ("index=b", "returned")])
        self.assertEqual(steps[1]["requested_windows"], ["-24h"])
        self.assertNotIn("private", repr(steps))
        self.assertFalse(chat_search.steps_for_reply(turn, dict(reply, report_timestamp="20260101_000000"), []))

    def test_text_envelopes_and_partial_zero_are_never_interchanged(self):
        for payload, state in (
            ('{"results":[{"event_count":0}]}', "returned"),
            ('{"results":[{"event_count":0}],"partial":true}', "partial"),
            ('{"results":[{"event_count":0}],"total_rows":2}', "partial"),
            ('{"results":[{"event_count":0}],"status_code":403}', "unconfirmed"),
            ('{"results":[{"event_count":-1}]}', "unconfirmed"),
            ('{"results":[{"event_count":0},{"event_count":1}]}', "unconfirmed"),
            ('{"results":[]}', "empty"),
        ):
            with self.subTest(payload=payload), chat_search.capture() as turn:
                chat_search.attempt("splunk_run_query", {"query": "| tstats count as event_count where index=a"})
                chat_search.received({"result": {"content": [{"type": "text", "text": payload}]}})
                self.assertEqual(turn[-1]["state"], state)
                self.assertEqual(turn[-1].get("event_count"), "0" if state == "returned" else None)

    def test_concurrent_turns_do_not_share_observations(self):
        async def question(name):
            with chat_search.capture() as turn:
                chat_search.attempt("splunk_run_query", {"query": name})
                await asyncio.sleep(0)
                return turn[-1]["query"]

        async def ask():
            return await asyncio.gather(question("one"), question("two"))

        self.assertEqual(asyncio.run(ask()), ["one", "two"])
