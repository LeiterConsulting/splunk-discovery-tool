"""Template ownership never substitutes for saved records, or authorizes a different run."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import chat_reports
import web_app
from discovery.summary_design import narrative_prompt, selected_rows, validate_design


class SummaryDesignTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.design = dict(version=1, style="handoff", audience="Shift lead",
                           purpose="Which records should we inspect for missing checkout traffic?",
                           context="A colleague believes spend doubled.", topics=["activity", "risks"])
        self.snapshot = chat_reports.Snapshot("20261024_090000", "original.json", {
            "overview": {"total_indexes": 41003}, "risk_register": [{"risk": "Unrelated"}, {"risk": "Checkout"}],
            "recommendations": [{"title": "EXCLUDED"}], "coverage_gaps": [],
        }, True)

    def test_portable_request_cannot_select_scope_or_bypass_limits(self):
        self.assertEqual(validate_design(self.design), self.design)
        for change in ({"version": True}, {"version": 2}, {"purpose": " "}, {"context": 1},
                       {"context": "X" * 801}, {"style": []}, {"topics": []}, {"topics": ["activity"] * 2},
                       {"topics": ["tool"]}, {"source": "foreign.json"}, {"provider": "other"},
                       {"topics": [{}]}, {"audience": "owner\x00"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_design({**self.design, **change})

    async def test_explicit_local_mode_never_uses_a_model_and_preserves_paths(self):
        generate = AsyncMock()
        reply = await chat_reports.tailored_summary(self.snapshot, self.design, "evidence", "", "", generate)
        generate.assert_not_called()
        self.assertEqual(reply["report_route"], "local")
        self.assertEqual(reply["tool_calls"], [])
        self.assertNotIn("EXCLUDED", json.dumps(reply))
        self.assertNotIn("41003", json.dumps(reply))
        self.assertNotIn("spend doubled", json.dumps(reply))
        rows = reply["summary_product"]["records"]
        self.assertEqual([r["title"] for r in rows], ["Activity", "Recorded risks", "Coverage"])
        self.assertEqual(rows[1]["paths"], [["risk_register", 1]])
        self.assertIn("partial", rows[-1]["text"])
        self.assertIn("No usable", rows[0]["text"])
        self.assertEqual(len(reply["capability_usage"][0]["chunks"]), 3)

    async def test_unsupported_notes_are_separate_from_evidence(self):
        generate = AsyncMock(return_value='{"answer":"Verify collection.","sources":[1,3]}\n\nUncited prose.')
        reply = await chat_reports.tailored_summary(self.snapshot, self.design, "question", "Challenge that.",
                                                    "Volume doubled", generate)
        self.assertEqual(reply["report_route"], "model")
        self.assertNotIn("Uncited", json.dumps(reply))
        self.assertEqual(reply["summary_product"]["cited"], [1, 3])
        generate.assert_awaited_once()
        data = json.loads(generate.call_args.args[0][1]["content"])
        self.assertEqual(data["unverified_context"], self.design["context"])
        self.assertEqual(data["previous_interpretation_to_check"], "Volume doubled")
        self.assertNotIn("doubled", json.dumps(data["records"]))
        self.assertNotIn("EXCLUDED", str(data))

    async def test_bad_references_or_competing_answers_revert_to_original_evidence(self):
        for response in ('{"answer":"Unsupported","sources":[4]}', '{"answer":"Unsupported","sources":[false]}',
                         '{"answer":"Unsupported","sources":[1]} {"answer":"second","sources":[2]}',
                         '{"answer":"Unsupported [1]","sources":[1]}', "No sources", None):
            reply = await chat_reports.tailored_summary(self.snapshot, self.design, "interpret", "", "",
                                                        AsyncMock(return_value=response))
            self.assertEqual(reply["report_route"], "fallback")
            self.assertNotIn("Unsupported", str(reply))
            self.assertIn("Coverage", reply["response"])

    async def test_pinned_chat_challenge_can_return_to_local_evidence(self):
        model = AsyncMock(return_value='{"answer":"Review the records.","sources":[1]}')
        reply = await chat_reports.tailored_summary(self.snapshot, self.design, "question", "What should we do?",
                                                    "Unconfirmed incident", model, private=True)
        self.assertEqual(reply["report_route"], "model")
        self.assertNotIn("spend doubled", str(model.call_args))
        local = await chat_reports.tailored_summary(self.snapshot, self.design, "question", "Show the evidence.",
                                                    reply["summary_product"]["interpretation"], model)
        self.assertEqual(local["report_route"], "local")
        self.assertEqual(local["summary_product"]["records"], reply["summary_product"]["records"])
        model.assert_awaited_once()

    async def test_supported_decision_does_not_excuse_a_contradictory_fact(self):
        design = {**self.design, "topics": ["activity", "inventory"]}
        for text, refs, route in (
            ("Escalation is unsupported. Index inventory size is unavailable.", [1, 2], "fallback"),
            ("The inventory and coverage sections are incomplete.", [1], "fallback"),
            ("Review the inventory and inspect the coverage before deciding.", [1], "model"),
        ):
            model = AsyncMock(return_value=json.dumps({"answer": text, "sources": refs}))
            reply = await chat_reports.tailored_summary(self.snapshot, design, "interpret", "", "", model)
            self.assertEqual(reply["report_route"], route)
            self.assertIn("41003", reply["response"])
            if route == "fallback":
                self.assertNotIn(text, reply["response"])

    def test_request_stays_in_the_narrative_and_selected_topics(self):
        report = self.snapshot.blueprint
        rows = selected_rows(report, self.design)
        prompt = narrative_prompt(self.snapshot.timestamp, self.design, rows)
        for value in ("Shift lead", "checkout traffic", "Checkout", "unverified_context", "Coverage"):
            self.assertIn(value, prompt)
        for value in ("EXCLUDED", "Unrelated", "41003"):
            self.assertNotIn(value, prompt)
        for bad in (None, [], {}, [None], [{"risk": None}]):
            rows = selected_rows({"risk_register": bad}, self.design)
            self.assertTrue(rows[1]["limited"])

    async def test_no_model_memory_or_fallback_on_unavailable_or_ambiguous_source(self):
        payload = {"message": "Prepare this brief", "report_timestamp": self.snapshot.timestamp,
                   "summary_design": self.design, "brief_mode": "evidence"}
        with patch.object(web_app, "_saved_snapshots", return_value=[self.snapshot]) as source, \
                patch.object(web_app, "update_chat_memory") as save, patch.object(web_app, "load_chat_memory") as load, \
                patch.object(web_app, "get_or_create_llm_client") as llm, patch.object(web_app, "sync_chat_settings_for_request"):
            for change in ({"report_timestamp": ""}, {"compare_report_timestamp": "20261003_090000"},
                           {"summary_design": {}}, {"brief_mode": None}, {"brief_claim": "fake"}):
                result = await web_app.chat_with_splunk_logic({**payload, **change})
                self.assertIn("error", result)
            source.assert_not_called()
            result = await web_app.chat_with_splunk_logic(payload)
            self.assertEqual(result["report_source"], self.snapshot.filename)
            source.side_effect = ValueError()
            result = await web_app.chat_with_splunk_logic(payload)
            self.assertIn("error", result)
            save.assert_not_called()
            load.assert_not_called()
            llm.assert_not_called()

    async def test_shared_generation_requires_matching_scope_and_no_existing_summary(self):
        request = dict(timestamp=self.snapshot.timestamp, summary_design=self.design, workspace_key="one")
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(web_app, "_require_accessible_discovery_session", return_value={}), \
                patch.object(web_app, "_get_discovery_session_scope_key", return_value="one"), \
                patch.object(web_app, "_is_runtime_worker_process", return_value=False), \
                patch.object(web_app, "_sync_runtime_state_from_disk"), \
                patch.object(web_app, "_discovery_scope_output_dir", return_value=Path(tmp)), \
                patch.object(web_app, "_summary_artifact_path", return_value=Path(tmp)/"cached.json"), \
                patch.object(web_app, "_launch_runtime_job_worker") as launch:
            for extra in ({"saved_only": True}, {"reconnect_only": True},
                          {"workspace_key": "two"}, {"summary_design": {"tools": True}}):
                with self.assertRaises(web_app.HTTPException):
                    await web_app._summarize_session_impl({**request, **extra}, request_scope_key="one")
            with self.assertRaises(web_app.HTTPException) as stopped:
                await web_app._summarize_session_impl({"timestamp": self.snapshot.timestamp,
                                                       "reconnect_only": True}, request_scope_key="one")
            self.assertEqual(stopped.exception.status_code, 409)
            saved = Path(tmp)/"cached.json"
            saved.write_text("original")
            with self.assertRaises(web_app.HTTPException) as failure:
                await web_app._summarize_session_impl(request, request_scope_key="one")
            self.assertEqual(failure.exception.status_code, 409)
            with self.assertRaises(web_app.HTTPException) as late:
                await web_app._save_summary_and_index(self.snapshot.timestamp, {"summary_design": self.design})
            self.assertEqual(late.exception.status_code, 409)
            self.assertEqual(saved.read_text(), "original")
            launch.assert_not_called()
