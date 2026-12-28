"""Journal tests use generated reports and isolated storage, without a server or provider."""
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
from chat_reports import Snapshot
from workbench import decisions
from tools.preview_four import blueprint


class DecisionTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "journal.db"
        self.key = Fernet.generate_key()
        self.ctx = SimpleNamespace(directory=self.path.parent, owner="reader", scope="one")
        self.target = {"earlier": "20261003_090000", "later": "20261024_090000", "index": "edge_proxy"}
        self.pair = [Snapshot(self.target[key], f"{key}.json", blueprint(total, count), False)
                     for key, total, count in (("earlier", 62, 851), ("later", 169, None))]
        self.base = "/api/discovery/decisions/"
        self.app = FastAPI()
        self.app.include_router(decisions.routes(
            lambda request: self.ctx, lambda *args: self.pair,
            lambda ctx: decisions.Journal(self.path, Fernet(self.key), ctx.owner, ctx.scope)))
        self.client = TestClient(self.app)
        self.update = {**self.target, "revision": 0, "action": "Keep monitoring", "note": "Inspect retained evidence.",
                       "ratings": ["Supported", "Incomplete"], "evidence": [decisions.version(s) for s in self.pair]}

    def save(self, **changes):
        return self.client.post(self.base+"save", json={**self.update, **changes})

    def history(self):
        return self.client.post(self.base+"history", json=self.target)

    def test_shift_observations_are_private_and_cannot_replace_records(self):
        note = "COUNT DIFFERS · Splunk 999"
        self.assertEqual(self.save(question="Should we escalate?", observations=note).status_code, 200)
        entry = self.history().json()["entries"][0]
        self.assertEqual(entry["question"], "Should we escalate?")
        self.assertEqual(entry["observations"], note)
        self.assertEqual(entry["records"][0]["count"], 851)
        self.assertNotIn(b"COUNT DIFFERS", self.path.read_bytes())
        self.ctx.owner = "another reader"
        self.assertEqual(self.history().json()["entries"], [])
        self.assertEqual(self.save(question="a"*1601).status_code, 422)

    def test_durable_history_separate_scope_and_user(self):
        self.assertEqual(self.save().status_code, 200)
        self.assertEqual(self.save(revision=1, note="Review original activity window.").status_code, 200)
        self.client = TestClient(self.app)
        history = self.history().json()["entries"]
        self.assertEqual([e["revision"] for e in history], [2, 1])
        self.assertEqual(history[1]["note"], self.update["note"])
        self.assertEqual(history[1]["records"][0]["workspace"], "one")
        self.assertEqual(history[1]["records"][0]["revision"], self.update["evidence"][0])
        self.assertIsNone(history[1]["records"][1]["count"])
        self.assertNotIn(b"edge_proxy", self.path.read_bytes())
        self.assertNotIn(b"Inspect retained evidence.", self.path.read_bytes())
        for owner, scope in [("observer", "one"), ("reader", "two")]:
            self.ctx.owner, self.ctx.scope = owner, scope
            self.assertEqual(self.history().json()["entries"], [])
            self.assertEqual(self.client.get(self.base+"recent").json()["entries"], [])

    def test_concurrent_amendments_require_review(self):
        self.assertEqual(self.save().status_code, 200)
        with ThreadPoolExecutor(max_workers=2) as workers:
            codes = list(workers.map(lambda i: self.save(revision=1, note=f"Reader {i}").status_code, [1, 2]))
        self.assertEqual(sorted(codes), [200, 409])
        self.assertEqual(len(self.history().json()["entries"]), 2)

    def test_unknown_and_changed_records_cannot_be_approved(self):
        self.assertEqual(self.save(ratings=["Supported", "Supported"]).status_code, 422)
        self.assertEqual(self.save(note="   ").status_code, 422)
        self.assertEqual(self.save(index="other").status_code, 404)
        self.assertEqual(self.save(owner="other").status_code, 422)
        self.assertEqual(self.save().status_code, 200)
        self.pair[0].blueprint["overview"]["total_indexes"] = 111
        self.assertEqual(self.save(revision=1).status_code, 409)
        data = self.history().json()
        self.assertNotEqual(data["evidence"], data["entries"][0]["evidence"])
        self.assertEqual(data["entries"][0]["revision"], 1)

    def test_versions_and_journal_are_paged(self):
        for i in range(22):
            self.assertEqual(self.save(revision=i, note=f"Note {i}").status_code, 200)
        rows = self.history().json()["entries"]
        self.assertEqual([r["revision"] for r in rows], list(range(22, 2, -1)))
        old = self.client.post(self.base+"history?before=3", json=self.target).json()["entries"]
        self.assertEqual([r["revision"] for r in old], [2, 1])
        self.assertEqual(len(self.client.get(self.base+"recent").json()["entries"]), 1)

    def test_unreadable_journal_is_never_silently_replaced(self):
        self.assertEqual(self.save().status_code, 200)
        self.key = Fernet.generate_key()
        self.assertEqual(self.history().status_code, 503)
        self.assertEqual(self.save(revision=1).status_code, 503)
        self.assertEqual(self.client.get(self.base+"recent").status_code, 503)


if __name__ == "__main__":
    unittest.main()
