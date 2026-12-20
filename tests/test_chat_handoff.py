"""Only recorded evidence from the same account, scope and interval can become a shift note."""
import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.fernet import Fernet

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import chat_handoff as handoff
import web_app as app
from incognito import IncognitoStore


def observation(index=None, count="13", state="returned", start="1797775292"):
    return {"query": f"| tstats count as event_count where index={index}" if index else handoff.INDEX_RANKING,
            "bounds": {"earliest": start, "latest": "1797778892", "count": 50}, "rolling_start": "-1h",
            "state": state, "event_count": count if index else None, "observed_at": 1797778901, "rows": 1,
            "raw": "never copy this"}


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.cipher = Fernet(Fernet.generate_key())
        self.binding = ["user_a", "workspace", "connection"]
        self.root = self.seal([observation()], ranking="rank1", ranked={"sample": "8"})
        self.check = self.seal([observation("sample")], direct=True, ranking="rank1")

    def seal(self, *args, **kwargs):
        return handoff.seal(self.cipher, self.binding, *args, **kwargs)

    def read(self, context, check=None):
        return handoff.open_evidence(self.cipher, self.binding, context, check)

    def render(self, context, check=None):
        evidence = self.read(context, check)
        return handoff.render(evidence, label="Lab", masked=False, note="", consumer=None,
                              links=[None] * len(evidence["observations"]))

    def test_masked_measurements_cannot_supply_free_text(self):
        step = observation()
        step["rows"] = "unexpected row text"
        step["bounds"]["count"] = "unexpected limit text"
        evidence = self.read(self.seal([step]))
        text = handoff.render(evidence, label="Lab", masked=True, note="", consumer=None, links=[None])
        self.assertIn("Index group count unconfirmed.", text)
        self.assertIn("MCP row limit · unconfirmed", text)
        self.assertNotIn("unexpected", text)

    def test_difference_requires_same_index_and_ranking(self):
        result = self.render(self.root, self.check)
        for phrase in ("+5 events", "8 events in the ranking", "13 events measured", "MCP row limit · 50",
                       "2026-12-20 14:01:32 UTC", "15:01:32 UTC", "Observed · 2026-12-20 15:01:41 UTC"):
            self.assertIn(phrase, result)
        self.assertNotIn("never copy", result)
        self.assertNotIn(self.root, result)
        self.assertIn("1 index group returned", result)
        self.assertIn("1 event measured", self.render(self.seal([observation("sample", "1")])))
        other = self.seal([observation("_internal")], direct=True, ranking="rank1")
        missing = self.render(self.root, other)
        self.assertIn("absent", missing)
        self.assertNotIn("Difference", missing)
        self.assertNotIn("0 events", missing)
        self.assertIsNone(self.read(self.root, self.seal([observation("sample")], direct=True, ranking="rank2")))
        self.assertIsNone(self.read(self.root, self.seal([observation("sample", start="1797775291")],
                                                       direct=True, ranking="rank1")))

    def test_incomplete_zero_and_overlapping_baselines(self):
        for state, phrase in (("partial", "Partial result"), ("empty", "No rows"), ("at_limit", "row limit")):
            note = self.render(self.seal([observation("main", "0", state)]))
            self.assertIn(phrase, note)
            self.assertNotIn("0 events measured", note)
        note = self.render(self.seal([observation("main", "0"), observation("main", start="1797692492")]))
        self.assertIn("0 events measured", note)
        self.assertEqual(note.count("Window · "), 2)
        self.assertIn("Overlapping", note)
        self.assertNotIn("Difference", note)

    def test_repeated_direct_check_pairs_only_the_same_index_and_protects_both(self):
        def direct(index, count, observed, **kwargs):
            row = dict(observation(index, count), observed_at=observed)
            return self.seal([row], direct=True, ranking="rank1", **kwargs)

        first = direct("_internal", "698272", 1797778901, private=True)
        last = direct("_internal", "698417", 1797778950)
        evidence = handoff.open_evidence(self.cipher, self.binding, self.root, last, first)
        self.assertTrue(evidence["private"])
        text = handoff.render(evidence, label="Lab", masked=True, note="", consumer=None, links=[None]*3)
        self.assertIn("absent from the ranking", text)
        self.assertIn("First direct check · 698,272", text)
        self.assertIn("Latest direct check · 698,417", text)
        self.assertIn("+145 events", text)
        self.assertNotIn("_internal", text)
        for a, b in ((last, first), (first, first), (first, self.check), (first, None)):
            self.assertIsNone(handoff.open_evidence(self.cipher, self.binding, self.root, b, a))

    def test_rejects_arbitrary_spl_moving_bounds_tampering_and_changed_principals(self):
        for step in (dict(observation(), query="search index=main | table _raw"),
                     dict(observation(), query="| tstats count as event_count where index=*"),
                     dict(observation(), bounds={"earliest": "-1h", "latest": "now"}),
                     dict(observation(), state="blocked"), dict(observation(), state="unconfirmed")):
            self.assertIsNone(self.seal([step]))
        self.assertIsNone(self.read(self.check))
        self.assertIsNone(self.read("broken"))
        for i in range(3):
            binding = self.binding.copy()
            binding[i] = "other"
            self.assertIsNone(handoff.open_evidence(self.cipher, binding, self.root, self.check))

    def test_direct_reference_is_a_dated_lead(self):
        view = {"history": [{"report": "v2_intelligence_blueprint_20261220_151440.json"}],
                "objects": [{"name": "Wrong", "app": "other", "disabled": False, "kind": "alerts", "direct": []},
                            {"name": "Daily", "app": "team", "disabled": False, "kind": "saved_searches",
                             "direct": ["sample"]}]}
        with patch.object(handoff, "environment", return_value=view):
            self.assertIsNone(handoff.consumer_hint(None, "unknown", False))
            self.assertNotIn("Daily", handoff.consumer_hint(None, "sample", True))
            note = handoff.consumer_hint(None, "sample", False)
            self.assertIn("20261220_151440", note)
            self.assertIn("team / Daily", note)
            self.assertIn("unverified", note)

    def test_preview_checks_current_and_original_incognito_and_never_sends_an_unreviewed_link(self):
        config = SimpleNamespace(active_mcp_config_name="Lab", mcp=SimpleNamespace(
            url="https://splunk.example.test:8089/services/mcp", token="fixture", verify_ssl=True))
        request = SimpleNamespace(headers={"X-Discovery-Workspace": "workspace"}, state=SimpleNamespace())
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(app, "_chat_search_context", return_value=(config, self.binding)), \
                patch.object(app.config_manager, "derived_fernet", return_value=self.cipher), \
                patch.object(app, "request_discovery_dir", return_value=Path(tmp)), \
                patch.object(app, "incognito_store", IncognitoStore(Path(tmp) / "privacy", Fernet(Fernet.generate_key()))) as store, \
                patch.object(app, "_capability_is_ready", return_value=True) as ready, \
                patch.object(app, "build_splunk_deeplink", return_value={"details": {"deeplink": {"url": "https://splunk.example.test/search"}}}) as build:
            def preview(**kwargs):
                payload = app.ChatHandoff(**{"context": self.root, "check": self.check, **kwargs})
                response = asyncio.run(app.preview_chat_handoff(request, payload))
                self.assertEqual(response.headers["cache-control"], "no-store")
                result = json.loads(response.body)
                self.assertEqual(result["note_masked"], bool(payload.masked and payload.note and payload.note not in result["content"]))
                return result["content"]

            store.masker(app.INCOGNITO_VAULT_SCOPE).seed({"host": ["lower", "review-node-7"]})
            hidden = preview(note="Check sample in Lab for 10.20.30.40 on lower and review-node-7")
            self.assertIn("Internal or lower-ranked indexes may be absent.", hidden)
            operator = next(line for line in hidden.splitlines() if line.startswith("Operator note"))
            self.assertNotIn("lower", operator)
            self.assertNotIn("review-node-7", operator)
            self.assertIn("host_", operator)
            self.assertIn("SPL · " + handoff.INDEX_RANKING, hidden)
            self.assertIn("SPL · | tstats count as event_count where index=INDEX_1", hidden)
            self.assertEqual(hidden.count("Window · 2026-12-20 14:01:32 UTC to 2026-12-20 15:01:32 UTC"), 2)
            self.assertIn("13 events measured", hidden)
            self.assertIn("MCP row limit · 50", hidden)
            for private in ("sample", "10.20.30.40", "Lab", "example.test", "https://", self.check):
                self.assertNotIn(private, hidden)
            self.assertIn("+5 events", hidden)
            build.assert_not_called()
            for note in ("token=abcd", "https://private.invalid", "https%3A%2F%2Fprivate.invalid", "_raw=event",
                         "Newline\nCopied", "Authorization: Bearer hello"):
                with self.assertRaises(app.HTTPException):
                    preview(masked=False, note=note)
            with self.assertRaises(app.ValidationError):
                preview(query="invented SPL")
            named = preview(masked=False, note="Check lower and review-node-7")
            self.assertIn("Check lower and review-node-7", named)
            self.assertIn("index=sample", named)
            self.assertEqual(build.await_count, 2)
            for call in build.await_args_list:
                action = call.args[1]
                self.assertEqual((action.earliest, action.latest), ("1797775292", "1797778892"))
            ready.return_value = False
            self.assertNotIn("https://", preview(masked=False))
            private_check = self.seal([observation("sample")], direct=True, ranking="rank1", private=True)
            with self.assertRaises(app.HTTPException):
                preview(masked=False, check=private_check)
            store.set_preference("user_a", True)
            with self.assertRaises(app.HTTPException):
                preview(masked=False)
            self.assertNotIn("https://", preview())
            with patch.object(store, "masker", side_effect=OSError):
                with self.assertRaises(app.HTTPException):
                    preview()
