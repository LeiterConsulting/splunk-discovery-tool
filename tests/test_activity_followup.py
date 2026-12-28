import copy
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock

from cryptography.fernet import Fernet
from fastapi import HTTPException
from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import activity_followup as follow
import chat_search


class ActivityFollowupTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.binding = ["owner", "scope", "caller"]
        self.pair = {"sources": [{"window": [100,86500], "untyped": False},
                                 {"window": [86500,172900], "untyped": False}],
                     "rows": [{"name": "web", "earlier": 10, "later": 0}]}
        self.cipher = Fernet(Fernet.generate_key())
        self.request = follow.Check(first="20260101_001100", second="20260102_001100", mode="replay",
                                    index="web", context=follow.seal(self.pair, self.binding, self.cipher))
        self.calls = []

    def plan(self, reseal=False):
        if reseal:
            self.request.context = follow.seal(self.pair, self.binding, self.cipher)
        return follow.plan(self.request, self.pair, self.binding, self.cipher, 200000)

    def test_cannot_replace_the_evidence_caller_or_request_a_search(self):
        with self.assertRaises(ValidationError):
            follow.Check(**self.request.model_dump(), query="index=other")
        for i in range(3):
            changed = self.binding.copy()
            changed[i] = "changed"
            with self.assertRaises(HTTPException):
                follow.plan(self.request, self.pair, changed, self.cipher, 200000)
        self.pair["rows"][0]["later"] = 50
        with self.assertRaises(HTTPException):
            self.plan()
        for name in ("other", "x *", "a|head"):
            self.request.index = name
            with self.assertRaises(HTTPException):
                self.plan(True)

    def test_disallow_bad_windows_and_keep_new_measurements_separate(self):
        for window in ([0,86400], [1,900], [200000,286400]):
            self.pair["sources"][0]["window"] = window
            with self.assertRaises(HTTPException):
                self.plan(True)
        self.pair["sources"][0]["window"] = None
        self.assertEqual([i["side"] for i in self.plan(True)], ["later"])
        self.pair["sources"][1]["untyped"] = True
        with self.assertRaises(HTTPException):
            self.plan(True)
        self.request.mode = "current"
        self.assertEqual(self.plan(), [{"window": [113600,200000], "side":"current", "expected":None}])

    def test_metric_record_cannot_be_read_as_a_current_event_zero(self):
        self.pair["rows"][0].update(points=[None, 0], later=None)
        self.request.mode = "current"
        with self.assertRaisesRegex(HTTPException, "metric points"):
            self.plan(True)
        self.request.mode = "replay"
        self.assertEqual([i["side"] for i in self.plan()], ["earlier"])

    async def run_check(self, *responses, guard=None):
        async def send(args):
            self.calls.append(copy.deepcopy(args))
            step = chat_search.attempt("splunk_run_query", args)
            r = responses[len(self.calls)-1]
            if r == "timeout":
                raise TimeoutError
            body = {"result":{"content":[{"type":"text","text":json.dumps(r)}]}}
            chat_search.received(body, step)
            return body
        self.calls = []
        return await follow.check_counts("web",self.plan(True),send,guard or Mock())

    async def test_later_first_preserves_zero_and_stops_at_difference(self):
        observed = await self.run_check({"results":[{"event_count":"0"}]}, {"results":[{"event_count":10}]})
        self.assertEqual([step["state"] for step in observed["checks"]], ["matched","matched"])
        self.assertEqual(observed["searches"], 2)
        self.assertEqual(self.calls[0], {"query":"| tstats count as event_count where index=web",
                                        "earliest_time":"86500","latest_time":"172900","row_limit":500})
        diff = await self.run_check({"results":[{"event_count":1}]})
        self.assertEqual(diff["checks"][0]["state"],"different")
        self.assertEqual(len(self.calls),1)
        self.request.mode = "current"
        now = await self.run_check({"results":[{"event_count":0}]})
        self.assertEqual(now["checks"][0]["state"],"current")

    async def test_no_retries_or_invented_zero_after_uncertainty(self):
        row = {"event_count": 0}
        for bad in ("timeout", {"results":[]}, {"results":[row,row]},
                    {"results":[row], "warnings":["partial"]}, {"results":[{"event_count":0, "count":42}]},
                    {"results":[{"event_count":False}]}, {"results":[row], "truncated":True},
                    {"results":[row], "total_rows":2}, {"results":[row], "partial":True},
                    {"results":[row], "preview":True}, {"error":"upstream private"}):
            result = await self.run_check(bad)
            self.assertEqual(result["checks"][0]["state"], "unconfirmed")
            self.assertIsNone(result["checks"][0]["observed"])
            self.assertEqual(len(self.calls),1)
            self.assertNotIn("private", str(result))

    async def test_reuse_only_within_request_and_discard_after_switch(self):
        self.pair["sources"][0]["window"] = self.pair["sources"][1]["window"]
        result = await self.run_check({"results":[{"event_count":0}]})
        self.assertTrue(result["checks"][1]["reused"])
        self.assertEqual(result["checks"][1]["state"],"different")
        self.assertEqual(len(self.calls),1)
        with self.assertRaises(HTTPException):
            await self.run_check({"results":[{"event_count":0}]}, guard=Mock(side_effect=[None, HTTPException(409)]))
        self.assertEqual(len(self.calls),1)
