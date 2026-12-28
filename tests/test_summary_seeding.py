"""Shared summaries must mask the selected report, including after a vault rotation."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import web_app
from incognito import IncognitoBlocked, IncognitoSession, IncognitoState, IncognitoStore, session_scope
from incognito.seeding import BLUEPRINTS_PER_FOLDER, blueprint_files, learn_summary_names, seed_from_outputs


class SummarySeedingTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = IncognitoStore(self.root / "private", Fernet(Fernet.generate_key()))
        self.session = self.store.open_session(
            owner="reader", provider_kind="cloud", scope="installation",
            feature="AI summary", state=IncognitoState(active=True),
        )

    async def test_worker_learns_selected_report_before_first_provider_call(self):
        stamp = "20260101_000000"
        selected = self.root / f"v2_intelligence_blueprint_{stamp}.json"
        selected.write_text(json.dumps({"discovered_inventory": {
            "hosts": ["archivednode07"], "indexes": ["archived_orders"],
        }}), encoding="utf-8")
        os.utime(selected, (1, 1))
        for i in range(BLUEPRINTS_PER_FOLDER):
            recent = self.root / f"v2_intelligence_blueprint_20260102_0000{i:02d}.json"
            recent.write_text('{"discovered_inventory":{"hosts":["newnode09"]}}', encoding="utf-8")
        self.assertNotIn(selected, blueprint_files(self.root, include_scopes=False))
        masker = self.session.masker
        seed_from_outputs(masker, self.root, include_scopes=False)
        self.assertIsNone(masker.vault.lookup("host", "archivednode07"))
        self.assertIsNotNone(masker.vault.lookup("host", "newnode09"))

        # Stop at client construction. No model, worker subprocess, or index is needed.
        class StopBeforeProvider(Exception):
            pass

        with session_scope(self.session), \
                patch.object(web_app, "_is_runtime_worker_process", return_value=True), \
                patch.object(web_app, "_discovery_scope_output_dir", return_value=self.root), \
                patch.object(web_app, "_summary_artifact_path", return_value=self.root / "summary.json"), \
                patch.object(web_app, "_set_summarization_progress"), \
                patch.object(web_app, "get_or_create_llm_client", side_effect=StopBeforeProvider), \
                self.assertRaises(StopBeforeProvider):
            await web_app._summarize_session_impl({"timestamp": stamp})
        text = "Review archivednode07 and archived_orders alongside newnode09."
        masked = self.session.mask_text(text)
        for name in ("archivednode07", "archived_orders", "newnode09"):
            self.assertNotIn(name, masked)
        self.assertEqual(self.session.restore_text(masked), text)
        self.assertEqual(seed_from_outputs(masker, self.root, include_scopes=False), 0)

    def test_partial_inventory_and_untyped_summary_fields(self):
        report = {
            "discovery_metrics": {"freshness": {"stale_indexes": ["quiet_orders"], "empty_indexes": ["empty_orders"]}},
            "finding_ledger": [
                {"data": {"hostname": "oldnode05", "hosts": ["oldnode06"], "index": "order_archive"}},
                {"data": {"title": "order_history", "totalEventCount": "10"}},
            ],
        }
        learn_summary_names(self.session, report)
        names = ["quiet_orders", "empty_orders", "oldnode05", "oldnode06", "order_archive", "order_history"]
        masked = self.session.mask_text("Review " + ", ".join(names) + " alongside index=main")
        for name in names:
            self.assertNotIn(name, masked)
        self.assertIn("index=main", masked)

    def test_inactive_session_skips_even_unreadable_report(self):
        for session in (None, IncognitoSession(IncognitoState(active=False))):
            self.assertEqual(learn_summary_names(session, None), 0)

    def test_unreadable_report_or_unavailable_vault_blocks_masked_generation(self):
        with self.assertRaises(IncognitoBlocked):
            learn_summary_names(self.session, [])
        with patch.object(self.session.masker, "seed", side_effect=OSError("mapping unavailable")):
            with self.assertRaises(IncognitoBlocked):
                learn_summary_names(self.session, {"discovered_inventory": {"hosts": ["oldnode05"]}})
        with self.assertRaises(IncognitoBlocked):
            self.session.mask_text("Review oldnode05")
        self.assertEqual(self.session.calls, [])
