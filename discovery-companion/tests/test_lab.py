from concurrent.futures import ThreadPoolExecutor
from http.client import RemoteDisconnected
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier, Lock
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import uuid4

from discovery_access import matches
from discovery_freshness import FreshnessService, dispatch_fields, request_spec, utc
from discovery_lab import LabError, Ledger
from discovery_submit import submit_once
from lab52 import independent_aggregate


class NativeComparisonTests(TestCase):
    def test_native_check_matches_local_scope_and_preserves_fractional_time(self):
        client = Mock()
        client.post.return_value.json.return_value = {
            "results": [{"event_count": "2", "latest_event_at": "1704067200.125001"}],
        }
        args = {"index": "main", "earliest_utc": "2024-01-01T00:00:00Z", "latest_utc": "2024-01-01T01:00:00Z"}
        result = independent_aggregate(client, args)
        request = client.post.call_args.kwargs["data"]
        self.assertEqual(request["search"].split("|")[0].strip(), 'search index="main" splunk_server=local')
        self.assertEqual((request["earliest_time"], request["latest_time"]), (1704067200, 1704070800))
        self.assertEqual(result["latest_event_at"], "2024-01-01T00:00:00.125001Z")
        with self.assertRaises(ValueError):
            independent_aggregate(client, dict(args, index="*"))
        client.post.assert_called_once()


class NativeFixture:
    def __init__(self):
        self.lock = Lock()
        self.posts = []
        self.cancels = []
        self.committed = {}
        self.hidden = False
        self.drop_reply = False
        self.job_changes = {}
        self.rows = None

    def submit(self, fields):
        sid = fields["id"]
        with self.lock:
            self.posts.append(sid)
            self.committed[sid] = fields
        if self.drop_reply:
            raise TimeoutError("Native reply lost after commit")
        return sid

    def cancel(self, sid):
        self.cancels.append(sid)
        self.committed.pop(sid, None)

    def job(self, sid):
        if sid not in self.committed or self.hidden:
            return None
        fields = self.committed[sid]
        return {"acl": {"owner": "caller"}, "content": {
            "sid": sid, "dispatchState": "DONE", "isDone": True, "isRealTimeSearch": False,
            "isFailed": False, "isFinalized": False, "messages": [], "resultCount": 1,
            "earliestTime": utc(int(fields["earliest_time"])), "latestTime": utc(int(fields["latest_time"])),
            "search": fields["search"], "request": fields, **self.job_changes,
        }}

    def results(self, sid):
        default = {"event_count": "3", "latest_event_at": self.committed[sid]["earliest_time"] + ".25"}
        return {"preview": False, "messages": [], "results": self.rows if self.rows is not None else [default]}


class AccessFixture:
    def __init__(self):
        self.fingerprint = "role-v1"

    def require(self, index):
        if index != "fixture":
            raise LabError(403, "index_unavailable")
        return self.fingerprint


class FreshnessTests(TestCase):
    def setUp(self):
        self.addCleanup((directory := TemporaryDirectory()).cleanup)
        self.root = Path(directory.name) / "state"
        self.native = NativeFixture()
        self.access = AccessFixture()
        self.now = 1796310000
        self.request_id = f"{self.now}-{uuid4().hex}"
        self.spec = {"index": "fixture", "earliest": self.now - 3600, "latest": self.now, "max_runtime_seconds": 45}

    def client(self, owner="caller"):
        return FreshnessService(Ledger(self.root, lambda: self.now), self.native, self.access, owner)

    def test_discarded_reply_and_conflicting_replay(self):
        self.client().start(self.request_id, self.spec)
        status = self.client().status(self.request_id)
        self.assertEqual(self.client().start(self.request_id, self.spec), status)
        self.assertEqual(status["status"], "complete")
        self.assertEqual(status["result"]["event_count"], 3)
        self.assertEqual(status["result"]["latest_event_at"], utc(self.spec["earliest"] + .25))
        with self.assertRaisesRegex(LabError, "request_conflict"):
            self.client().start(self.request_id, {**self.spec, "max_runtime_seconds": 10})
        self.assertEqual(self.native.posts, [status["job_ref"]])
        self.assertEqual(self.client("other").status(self.request_id)["status"], "not_found")

    def test_native_commit_with_missing_reply_and_temporarily_missing_job(self):
        self.native.drop_reply = self.native.hidden = True
        self.assertEqual(self.client().start(self.request_id, self.spec)["status"], "dispatch_unconfirmed")
        self.now += 50
        self.assertEqual(self.client().start(self.request_id, self.spec)["status"], "dispatch_unconfirmed")
        self.native.hidden = False
        status = self.client().status(self.request_id)
        self.assertEqual(status["status"], "complete")
        self.assertEqual(self.native.posts, [status["job_ref"]])

    def test_concurrent_starts_share_one_dispatch_claim(self):
        barrier = Barrier(8)

        def start(_):
            barrier.wait()
            return self.client().start(self.request_id, self.spec)["job_ref"]

        with ThreadPoolExecutor(max_workers=8) as pool:
            replies = list(pool.map(start, range(8)))
        self.assertEqual(set(replies), {replies[0]})
        self.assertEqual(self.native.posts, [replies[0]])

    def test_verified_zero_and_invalid_rows(self):
        self.client().start(self.request_id, self.spec)
        self.native.rows = [{"event_count": "0"}]
        status = self.client().status(self.request_id)
        self.assertEqual(status["result"]["event_count"], 0)
        self.assertIsNone(status["result"]["latest_event_at"])
        for rows in ([], [{"event_count": "1"}], [{"event_count": "1", "latest_event_at": str(self.spec["latest"])}]):
            with self.subTest(rows=rows):
                self.native.rows = rows
                status = self.client().status(self.request_id)
                self.assertEqual(status["code"], "invalid_aggregate")
                self.assertNotIn("result", status)

    def test_incomplete_job_withholds_result(self):
        self.client().start(self.request_id, self.spec)
        for changes, code in (
            ({"isFinalized": True}, "search_finalized"),
            ({"messages": [{"type": "WARN"}]}, "completion_unverified"),
            ({"earliestTime": utc(self.now - 10)}, "window_mismatch"),
            ({"request": {**dispatch_fields(self.spec, self.native.posts[0]), "sample_ratio": "2"}}, "bounds_unverified"),
        ):
            with self.subTest(code=code):
                self.native.job_changes = changes
                status = self.client().status(self.request_id)
                self.assertEqual(status["code"], code)
                self.assertNotIn("result", status)

    def test_permissions_rechecked_and_cancel_stays_owner_private(self):
        with self.assertRaisesRegex(LabError, "index_unavailable"):
            self.client().start(self.request_id, {**self.spec, "index": "denied"})
        self.assertFalse(self.native.posts)
        start = self.client().start(self.request_id, self.spec)
        self.access.fingerprint = "role-v2"
        self.assertEqual(self.client().status(self.request_id)["code"], "access_scope_changed")
        self.assertEqual(self.client("other").cancel(self.request_id)["status"], "not_found")
        self.native.job_changes = {"dispatchState": "RUNNING"}
        self.assertEqual(self.client().cancel(self.request_id)["status"], "cancel_confirmed")
        self.assertEqual(self.client().status(self.request_id)["status"], "cancel_confirmed")
        self.assertEqual(self.native.cancels, [start["job_ref"]])

    def test_cancel_visibility_gap_suppresses_results_until_reconciled(self):
        start = self.client().start(self.request_id, self.spec)
        self.native.hidden = True
        self.assertEqual(self.client().cancel(self.request_id)["status"], "cancel_unconfirmed")
        self.native.hidden = False
        self.assertNotIn("result", self.client().status(self.request_id))
        self.assertEqual(self.client().cancel(self.request_id)["status"], "cancel_confirmed")
        self.assertEqual(self.native.cancels, [start["job_ref"]])

    def test_provisioned_db_loss_refuses_dispatch(self):
        self.client().start(self.request_id, self.spec)
        (self.root / "requests.sqlite3").unlink()
        with self.assertRaisesRegex(LabError, "ledger_missing"):
            self.client().start(self.request_id, self.spec)
        self.assertEqual(len(self.native.posts), 1)

    def test_expired_unseen_request_and_invalid_bounds(self):
        self.now += 601
        with self.assertRaisesRegex(LabError, "request_expired"):
            self.client().start(self.request_id, self.spec)
        with self.assertRaisesRegex(LabError, "invalid_bounds"):
            request_spec({"index": "fixture", "earliest_utc": "-24h", "latest_utc": "now", "max_runtime_seconds": 45})
        self.assertFalse(self.native.posts)

    def test_splunk_internal_index_wildcard_boundary(self):
        self.assertTrue(matches("main", ["*"]))
        self.assertFalse(matches("_internal", ["*"]))
        self.assertTrue(matches("_internal", ["_*"]))

    def test_submit_transport_does_not_retry_a_lost_http_response(self):
        with patch("discovery_submit.connection") as factory:
            connection = factory.return_value
            connection.getresponse.side_effect = RemoteDisconnected("Response lost")
            with self.assertRaises(RemoteDisconnected):
                submit_once("test-session", {"id": "example"})
            factory.assert_called_once()
            connection.request.assert_called_once()
            connection.close.assert_called_once()
