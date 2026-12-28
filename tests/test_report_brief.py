"""The reader, Chat and summary worker must agree about missing evidence."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import chat_reports
import web_app
from discovery.report_brief import evidence_brief, summary_instructions


def example():
    window = {"earliest_time": "100", "latest_time": "86500"}
    return {
        "overview": {"total_indexes": 4},
        "readiness_score": 0,
        "coverage_gaps": [],
        "discovered_inventory": {"index_types": {"orders": "event", "web": "event"}},
        "discovery_step_status": {"analytics:recent_index_activity": {"status": "ok", "truncated": False}},
        "discovery_metrics": {"freshness": dict(window, status="measured", checked_indexes=2,
                                                active_indexes=1, stale_indexes=["orders"], empty_indexes=[])},
        "finding_ledger": [{"data": {"analytics_id": "recent_index_activity", "data":
                           dict(window, checked_indexes=2, recent_event_counts={"web": 750},
                                indexes_without_recent_events=["orders"])}}],
    }


class RunEvidence(unittest.IsolatedAsyncioTestCase):
    def test_missing_and_measured_zero_have_distinct_trends(self):
        newest = dict(timestamp="20260923_122200", readiness_score=0, overview={"total_indexes": 0})
        older = dict(timestamp="20260922_122200", overview={"total_indexes": 0})
        with patch.object(web_app, "load_discovery_sessions", return_value=[newest, older]), \
                patch.object(web_app, "hydrate_discovery_session", side_effect=lambda x: x):
            data = web_app.build_discovery_dashboard_payload()
            self.assertEqual(data["kpis"]["readiness_score"], 0)
            self.assertIsNone(data["kpis"]["total_sourcetypes"])
            self.assertEqual(data["trends"]["indexes_delta"], 0)
            self.assertIsNone(data["trends"]["readiness_delta"])
            self.assertIsNone(web_app.build_discovery_compare_payload()["metrics"]["readiness"]["delta"])
            self.assertFalse(web_app.build_discovery_compare_payload("20200101_000000")["has_data"])
            older["readiness_score"] = 5
            self.assertEqual(web_app.build_discovery_dashboard_payload()["trends"]["readiness_delta"], -5)

    def test_latest_environment_answer_preserves_unknowns_and_timestamp(self):
        answer, _ = web_app.build_report_intent_response("environment_summary", {
            "timestamp": "20261024_090000", "overview": {"total_indexes": 0, "total_hosts": None}})
        self.assertIn("2026-10-24 09:00", answer)
        self.assertIn("0 indexes", answer)
        self.assertIn("hosts unknown", answer)
        self.assertIn("No readiness score", answer)
        self.assertNotIn("0/100", answer)

    def test_partial_exports_do_not_invent_readiness(self):
        stamp = "20260923_122200"
        with tempfile.TemporaryDirectory() as tmp, patch.object(web_app, "_discovery_scope_output_dir", return_value=Path(tmp)):
            (Path(tmp) / f"discovery_export_{stamp}.json").write_text('{"overview": {}}')
            session = {"timestamp": stamp}
            self.assertNotIn("readiness_score", web_app.hydrate_discovery_session(session))
            session["readiness_score"] = 0
            self.assertEqual(web_app.hydrate_discovery_session(session)["readiness_score"], 0)

    async def test_reader_chat_and_prompt_share_the_same_measurements(self):
        report = example()
        rows = evidence_brief(report)
        self.assertIn("0/100", rows[0]["text"])
        self.assertIn("1 of 2 checked event indexes", rows[1]["text"])
        self.assertIn("UTC, end exclusive", rows[1]["text"])
        self.assertIn("0", rows[2]["text"])
        snap = chat_reports.Snapshot("20261024_090000", "selected.json", report, False)
        model = AsyncMock()
        for question in ["Give me an evidence brief", "Summarize this run.", "What evidence is missing?"]:
            answer = await chat_reports.answer(snap, question, "", model)
            self.assertEqual(answer["report_source"], snap.filename)
            self.assertEqual(answer["tool_calls"], [])
            for row in rows:
                self.assertIn(row["text"], answer["response"])
                self.assertIn(row["text"], summary_instructions(snap.timestamp, rows))
                for path in row["paths"]:
                    node = report
                    for key in path:
                        node = node[key]
        model.assert_not_awaited()

    async def test_short_model_answer_cannot_omit_comparison_method(self):
        snap = chat_reports.Snapshot("20261024_090000", "selected.json", example(), False)
        model = AsyncMock(return_value='{"answer":"A baseline is needed.","sources":[2]}')
        reply = await chat_reports.answer(
            snap, "Does the share of active indexes prove event volume dropped? Recommend a check.",
            "Summarize this run.", model,
        )
        self.assertIn("1 of 2 enabled event indexes", reply["response"])
        self.assertIn("same indexes, unit, window length and access", reply["response"])
        self.assertEqual(reply["report_route"], "model")
        model.assert_awaited_once()

    def test_gaps_and_incompatible_records_do_not_establish_health(self):
        report = example()
        report.pop("coverage_gaps")
        report.pop("readiness_score")
        report["finding_ledger"][0]["data"]["data"]["latest_time"] = "99000"
        rows = evidence_brief(report)
        self.assertTrue(all(row["limited"] for row in rows))
        self.assertIn("unavailable", rows[0]["text"])
        self.assertNotIn("1 of 2", rows[1]["text"])
        self.assertIn("unavailable", rows[2]["text"])
        for bad in (None, [], {}, {"discovery_metrics": True}, {"discovery_step_status": {"foo": None}}):
            self.assertEqual(len(evidence_brief(bad)), 3)

    async def test_reading_saved_content_cannot_launch_a_worker_or_rewrite_it(self):
        stamp = "20260923_122200"
        request = {"timestamp": stamp, "saved_only": True}
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(web_app, "_discovery_scope_output_dir", return_value=Path(tmp)), \
                patch.object(web_app, "_summary_artifact_path", return_value=Path(tmp) / "summary.json"), \
                patch.object(web_app, "_get_summarization_progress", return_value={}), \
                patch.object(web_app, "_set_summarization_progress") as progress, \
                patch.object(web_app, "_handle_summary_background_request") as worker:
            source = Path(tmp) / "summary.json"
            (Path(tmp) / f"v2_intelligence_blueprint_{stamp}.json").write_text(json.dumps(example()))
            valid = dict(session_id=stamp, schema_version="2", trend_signals={}, risk_register=[],
                         recursive_investigations=[], ai_summary="Saved interpretation")
            for bad in (None, {}, dict(valid, session_id="20260923_122201")):
                if bad is not None:
                    source.write_text(json.dumps(bad))
                with self.assertRaises(web_app.HTTPException) as error:
                    await web_app._summarize_session_impl(request)
                self.assertEqual(error.exception.status_code, 409)
            source.write_text(json.dumps(valid))
            loaded = await web_app._summarize_session_impl(request)
            self.assertTrue(loaded["from_cache"])
            self.assertEqual(source.read_text(), json.dumps(valid))
            progress.assert_not_called()
            worker.assert_not_called()
