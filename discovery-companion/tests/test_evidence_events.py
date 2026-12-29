"""Offline native job and result fixtures for event evidence receipts."""

import json
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

from discovery_evidence_events import event_aggregate
from discovery_freshness import utc
from discovery_lab import LabError

MANIFEST = Path(__file__).resolve().parents[2] / "plugins/m26_14_advisor/plugin.json"
QUERIES = [p["query"] for p in json.loads(MANIFEST.read_text(encoding="utf-8"))["packs"] if p["kind"] == "events"]
END = 1700000000
START = END - 3600


class EventEvidenceTests(TestCase):
    def setUp(self):
        self.args = dict(principal="caller", request_id="a" * 32, query=QUERIES[0], earliest=START, latest=END)
        self.native = Mock()
        self.native.submit.side_effect = lambda fields: fields["id"]
        self.native.job.side_effect = self.job
        self.owner = "caller"
        self.changes = {}
        self.request_changes = {}
        self.row = dict(match_count="3", earliest_epoch=str(START), latest_epoch=str(END) + ".000",
                        newest_event_epoch=str(START) + ".25", observed_at_epoch=str(END + 1))
        self.payload = dict(preview=False, messages=[], results=[self.row])
        self.native.results.return_value = self.payload

    def job(self, sid):
        fields = self.native.submit.call_args.args[0]
        return {"acl": {"owner": self.owner}, "content": {
            "sid": sid, "search": fields["search"], "request": {**fields, **self.request_changes},
            "earliestTime": utc(START), "latestTime": utc(END),
            "isDone": True, "isFailed": False, "isFinalized": False, "isRealTimeSearch": False,
            "messages": [], "resultCount": 1, "dispatchState": "DONE", **self.changes,
        }}

    def run_check(self, **kwargs):
        return event_aggregate(self.native, **{**self.args, **kwargs})

    def test_each_fixed_event_template_returns_only_numeric_aggregate_and_bounded_proof(self):
        self.assertEqual(len(QUERIES), 5)
        for query in QUERIES:
            with self.subTest(query=query.split("|")[0]):
                self.native.reset_mock()
                row, proof = self.run_check(query=query)
                self.assertEqual(row, dict(match_count=3, earliest_epoch=START, latest_epoch=END,
                                           newest_event_epoch=START + .25, observed_at_epoch=END + 1))
                self.assertEqual(proof, dict(dispatch_state="DONE", result_count=1, preview=False, finalized=False,
                                             failed=False, earliest_epoch=START, latest_epoch=END))
                self.native.submit.assert_called_once()
                fields = self.native.submit.call_args.args[0]
                sid = fields["id"]
                self.assertRegex(sid, r"^discovery_evidence_[0-9a-f]{40}$")
                self.assertEqual(fields, dict(id=sid, search=query, exec_mode="normal", max_time="12",
                                              earliest_time=str(START), latest_time=str(END),
                                              allow_partial_results="false", enable_lookups="false", sample_ratio="1"))
                self.native.job.assert_called_once_with(sid)
                self.native.results.assert_called_once_with(sid)

    def test_identity_scopes_deterministic_dispatch_id(self):
        ids = []
        for self.owner, request_id in (("caller", "a"), ("caller", "a"), ("other", "a"), ("caller", "b")):
            self.run_check(principal=self.owner, request_id=request_id * 32)
            ids.append(self.native.submit.call_args.args[0]["id"])
        self.assertEqual(ids[0], ids[1])
        self.assertEqual(len(set(ids)), 3)

    def test_foreign_ambiguous_or_missing_job_identity_never_reads_results(self):
        for change in ({"sid": "other"}, {"eai:acl": {"owner": "other"}}):
            self.changes = change
            with self.assertRaisesRegex(LabError, "native_job_identity_mismatch"):
                self.run_check()
        self.changes = {}
        self.owner = "other"
        with self.assertRaisesRegex(LabError, "native_job_identity_mismatch"):
            self.run_check()
        for entry in (None, {}, {"content": {}}, {"acl": [], "content": {}}):
            self.native.job.side_effect = None
            self.native.job.return_value = entry
            with self.assertRaises(LabError):
                self.run_check()
        self.native.results.assert_not_called()

    def test_polling_waits_for_terminal_result_and_does_not_resubmit(self):
        def poll(sid):
            entry = self.job(sid)
            if self.native.job.call_count < 3:
                entry["content"].update(dispatchState="RUNNING", isDone=False, resultCount=0)
                entry["content"].pop("messages")
            else:
                entry["content"].update(isDone="1", isFinalized="0", isFailed=0, doneProgress=1.0,
                                        messages=[dict(type="INFO", text="Search completed")])
            return entry

        self.native.job.side_effect = poll
        with patch("discovery_evidence_events.time.sleep") as sleep:
            self.run_check()
        self.assertEqual(sleep.call_count, 2)
        self.native.submit.assert_called_once()
        self.native.results.assert_called_once()

    def test_unconfirmed_dispatch_is_never_retried(self):
        for outcome in (TimeoutError("private"), RuntimeError("private"), None, "other"):
            self.native.reset_mock()
            self.native.submit.side_effect = [outcome]
            with self.assertRaises(LabError) as caught:
                self.run_check()
            self.assertNotIn("private", str(caught.exception))
            self.native.submit.assert_called_once()
            self.native.job.assert_not_called()
            self.native.results.assert_not_called()

    def test_native_error_text_does_not_enter_the_receipt(self):
        for operation in (self.native.job, self.native.results):
            self.native.reset_mock()
            self.native.job.side_effect = self.job
            operation.side_effect = RuntimeError("private")
            with self.assertRaisesRegex(LabError, "^completion_unverified$"):
                self.run_check()
            self.native.submit.assert_called_once()
            operation.assert_called_once()

    def test_one_deadline_covers_polling_and_result_readback(self):
        for slow_call in ("job", "results"):
            with self.subTest(slow_call=slow_call), patch("discovery_evidence_events.time") as clock:
                self.native.reset_mock()
                clock.monotonic.side_effect = lambda: 12 * getattr(self.native, slow_call).call_count
                with self.assertRaisesRegex(LabError, "search_timeout"):
                    self.run_check()
                self.native.submit.assert_called_once()
        self.changes = dict(dispatchState="RUNNING", isDone=False)
        with patch("discovery_evidence_events.time") as clock:
            clock.monotonic.side_effect = lambda: clock.sleep.call_count * .2
            with self.assertRaisesRegex(LabError, "search_timeout"):
                self.run_check()
            self.assertEqual(clock.sleep.call_count, 60)

    def test_invalid_identity_and_bounds_are_rejected_before_dispatch(self):
        for args in (dict(principal=""), dict(request_id="abc"), dict(request_id="A" * 32),
                     dict(query=""), dict(query="search index=fixture earliest=-12h"),
                     dict(earliest=True), dict(latest=str(END)), dict(earliest=0), dict(earliest=END),
                     dict(earliest=END + 1), dict(earliest=END - 30 * 86400 - 1)):
            with self.subTest(args=args), self.assertRaises(LabError):
                self.run_check(**args)
        self.native.submit.assert_not_called()
        first = END - 30 * 86400
        self.changes["earliestTime"] = utc(first)
        self.row.update(earliest_epoch=first, newest_event_epoch=first)
        self.assertEqual(self.run_check(earliest=first)[0]["newest_event_epoch"], first)

    def test_terminal_state_bounds_and_dispatch_controls_cannot_be_assumed(self):
        for change in (dict(dispatchState="FAILED"), dict(isDone=False), dict(isDone=1.0), dict(isFailed=True),
                       dict(isFailed=None), dict(isFinalized=1), dict(isRealTimeSearch="1"), dict(resultCount=2),
                       dict(isPaused=True), dict(doneProgress=.7),
                       dict(earliestTime=utc(START + 1)), dict(latestTime=utc(END + 1)), dict(latestTime="now"),
                       dict(search="other"), dict(request=None)):
            with self.subTest(change=change), self.assertRaises(LabError):
                self.changes = change
                self.run_check()
        self.changes = {}
        for key in ("search", "id", "earliest_time", "latest_time", "max_time", "sample_ratio",
                    "allow_partial_results", "enable_lookups", "exec_mode"):
            with self.subTest(key=key), self.assertRaises(LabError):
                self.request_changes = {key: "other"}
                self.run_check()
        self.native.results.assert_not_called()

    def test_diagnostics_and_partial_signals_on_either_response_block_completion(self):
        for change in (dict(messages=[{"type": "WARN", "text": "private"}]), dict(messages=None),
                       dict(messages=[{"type": "INFO", "text": "Results were truncated."}]),
                       dict(messages=[{"type": ["INFO"]}]),
                       dict(messages=[{"type": "ERROR"}]), dict(warnings=["private"]), dict(isTimedOut=True),
                       dict(isTruncated="1"), dict(truncated=True), dict(partial=True), dict(sampled=True)):
            for layer in (self.changes, self.payload):
                with self.subTest(change=change), patch.dict(layer, change), self.assertRaises(LabError) as caught:
                    self.run_check()
                self.assertNotIn("private", str(caught.exception))

    def test_exactly_one_final_aggregate_is_required(self):
        for change in (dict(preview=True), dict(preview=0), dict(init_offset=1), dict(results=[]),
                       dict(total_rows=2), dict(complete=False), dict(sid="other"), dict(dispatchState="RUNNING"),
                       dict(results=[self.row, self.row]), dict(results=[None]), dict(results=None)):
            with self.subTest(change=change), patch.dict(self.payload, change), self.assertRaises(LabError):
                self.run_check()
        for change in (dict(match_count=True), dict(match_count=-1), dict(match_count=2**53),
                       dict(match_count="3.0"), dict(earliest_epoch=START + 1), dict(latest_epoch=END - 1),
                       dict(earliest_epoch=str(START) + ".000000001"), dict(newest_event_epoch=None),
                       dict(newest_event_epoch="NaN"), dict(newest_event_epoch=START - 1),
                       dict(newest_event_epoch=END), dict(observed_at_epoch=END - 1),
                       dict(observed_at_epoch=float("inf")), dict(_raw="private")):
            with self.subTest(change=change), patch.dict(self.row, change), self.assertRaises(LabError):
                self.run_check()

    def test_zero_requires_an_absent_newest_timestamp_and_all_bounds(self):
        self.row["match_count"] = "0"
        with self.assertRaises(LabError):
            self.run_check()
        self.row.pop("newest_event_epoch")
        for change in ({}, dict(newest_event_epoch=None), dict(newest_event_epoch="")):
            with patch.dict(self.row, change):
                row, proof = self.run_check()
                self.assertEqual(row["match_count"], 0)
                self.assertIsNone(row["newest_event_epoch"])
                self.assertEqual(proof["result_count"], 1)
        self.row.pop("earliest_epoch")
        with self.assertRaises(LabError):
            self.run_check()
