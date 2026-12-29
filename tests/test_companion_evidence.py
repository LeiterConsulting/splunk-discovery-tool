"""Caller and completion proofs, independently of provider availability."""

import copy
import json
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from capabilities import companion_evidence as ce, evidence, plugin_checks as checks

PACKS = json.loads((ROOT / "plugins/m26_14_advisor/plugin.json").read_text())["packs"]
END = 1777777777


def fixture(which):
    pack = PACKS[which]
    _, window = checks.plan(
        pack, checks.Validation(pack_id=pack["id"], earliest="-1h"), END
    )
    args = ce.arguments(pack, window)
    if pack["kind"] == "events":
        proof = dict(
            earliest_epoch=END - 3600,
            latest_epoch=END,
            dispatch_state="DONE",
            result_count=1,
            preview=False,
            finalized=False,
            failed=False,
        )
        aggregate = dict(
            match_count="0",
            earliest_epoch=END - 3600,
            latest_epoch=END,
            observed_at_epoch=END,
        )
    else:
        proof = dict(total=660, pages=4, page_size=200, stable=True)
        aggregate = dict(
            inspected_count=660,
            checked_count=660,
            match_count=10,
            observed_at_epoch=END,
        )
    item = dict(
        **args,
        principal="owner",
        kind=pack["kind"],
        complete=True,
        proof=proof,
        aggregate=aggregate,
    )
    envelope = {"truncated": False, "total_rows": 1, "results": [item]}
    return (
        pack,
        args,
        window,
        {"http_status": 200, "body": {"result": {"structuredContent": envelope}}},
        item,
    )


class ReceiptTests(unittest.IsolatedAsyncioTestCase):
    def test_verified_zero_and_four_pages(self):
        for which in [1, 6]:
            pack, args, w, reply, item = fixture(which)
            rows, complete, _, receipt = ce.validate(reply, args, "owner", w)
            self.assertTrue(complete and receipt["verified"])
            self.assertNotIn("principal", receipt)
            self.assertEqual(receipt["request_id"], args["request_id"])
            summary = evidence.summarize(
                pack, rows, complete=complete, window_seconds=3600, paged=which == 6
            )
            self.assertEqual(summary["status"], "gap" if which == 1 else "observed")

    def test_reject_incomplete_or_unbound(self):
        for which in [1, 6]:
            _, args, w, reply, item = fixture(which)
            for key in [*args, "principal", "complete", "kind"]:
                with self.subTest(key=key), self.assertRaises(checks.CheckFailure):
                    bad = copy.deepcopy(reply)
                    bad["body"]["result"]["structuredContent"]["results"][0][key] = (
                        "wrong"
                    )
                    ce.validate(bad, args, "owner", w)
            for key in item["proof"]:
                with self.subTest(key=key), self.assertRaises(checks.CheckFailure):
                    bad = copy.deepcopy(reply)
                    bad["body"]["result"]["structuredContent"]["results"][0]["proof"][
                        key
                    ] = None
                    ce.validate(bad, args, "owner", w)
            for key, value in (
                ("truncated", True),
                ("total_rows", True),
                ("warnings", ["partial"]),
            ):
                with self.assertRaises(checks.CheckFailure):
                    bad = copy.deepcopy(reply)
                    bad["body"]["result"]["structuredContent"][key] = value
                    ce.validate(bad, args, "owner", w)

    def test_projection_cannot_disagree_with_pages_or_job(self):
        for index, name in ((1, "earliest_epoch"), (6, "inspected_count")):
            _, args, w, reply, item = fixture(index)
            item["aggregate"][name] += 1
            with self.assertRaises(checks.CheckFailure):
                ce.validate(reply, args, "owner", w)

    async def test_lost_dispatch_is_not_replayed(self):
        pack, _, window, _, _ = fixture(1)
        schema = {
            "type": "object",
            "required": list(ce.FIELDS),
            "properties": {k: {"type": "string"} for k in ce.FIELDS},
        }
        cat = {
            "ok": True,
            "tools": [ce.TOOL, ce.USER_INFO_TOOL],
            "schemas": {ce.TOOL: schema},
        }
        identity = {
            "http_status": 200,
            "body": {
                "result": {"structuredContent": {"results": [{"username": "owner"}]}}
            },
        }
        with patch.object(
            ce,
            "call_tool",
            new=AsyncMock(side_effect=[identity, {"http_status": None}]),
        ) as calls:
            with self.assertRaises(checks.CheckFailure):
                await ce.execute(
                    SimpleNamespace(url="https://lab.example", verify_ssl=True),
                    cat,
                    pack,
                    window,
                    Mock(),
                )
            self.assertEqual(
                [c.args[1] for c in calls.await_args_list], [ce.USER_INFO_TOOL, ce.TOOL]
            )
            self.assertEqual(set(calls.await_args_list[1].args[2]), ce.FIELDS)
