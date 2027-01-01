import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import chat_reports
from chat_agent import CHAT_EVIDENCE_RULES, CHAT_PURPOSE, build_grounded_chat_prompt


class SavedReportTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.stamp = "20261123_123044"
        self.name = f"v2_intelligence_blueprint_{self.stamp}.json"
        self.snapshot = chat_reports.Snapshot(self.stamp, self.name, {
            "overview": {"total_indexes": 64},
            "readiness_score": 78,
            "score_basis": {"components": {"data_freshness": {"points": 7.5, "max": 30}}},
            "risk_register": [{"risk": "Coverage unknown", "severity": "high"}],
            "finding_ledger": [{"title": "Ingress", "findings": ["Onboarding pending"], "data": "private raw field"}],
        }, partial=True)

    def test_requires_registered_regular_file_for_exact_time(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / self.name
            session = {"timestamp": self.stamp, "report_paths": [self.name]}
            other = root / "other.json"
            other.write_text(json.dumps(self.snapshot.blueprint))
            target.symlink_to(other)
            with self.assertRaises(ValueError):
                chat_reports.read_snapshot(root, session, self.stamp)
            target.unlink()
            target.write_text(other.read_text())
            self.assertEqual(chat_reports.read_snapshot(root, session, self.stamp).filename, self.name)
            for bad in [{"report_paths": []}, {"timestamp": "20261219_122222"}]:
                with self.assertRaises(ValueError):
                    chat_reports.read_snapshot(root, {**session, **bad}, self.stamp)
            for invalid in ("null", "{}", '{"overview": []}', "{"):
                target.write_text(invalid)
                with self.assertRaises(ValueError):
                    chat_reports.read_snapshot(root, session, self.stamp)

    async def test_direct_evidence_and_live_handoff(self):
        model = AsyncMock()
        for message, phrase in [
            ("How many indexes?", "64 indexes"), ("Explain the readiness score", "7.5/30"),
            ("How many risks?", "1 recorded"), ("Top risks", "Coverage unknown"),
            ("What are the coverage gaps?", "Coverage is unknown"),
        ]:
            reply = await chat_reports.answer(self.snapshot, message, "", model)
            self.assertIn(phrase, reply["response"])
            usage, = reply["capability_usage"]
            self.assertIn("partial", usage["contribution"])
            for i, chunk in enumerate(usage["chunks"], 1):
                self.assertIn(f"[{i}]", reply["response"])
                self.assertEqual(chunk["source"], self.name)
        reply = await chat_reports.answer(self.snapshot, "Run a search", "", model)
        self.assertIn("Latest + live", reply["response"])
        self.assertFalse(reply["tool_calls"])
        reply = await chat_reports.answer(self.snapshot, "Turn this report into a dashboard", "", model)
        self.assertIn("Latest + live", reply["response"])
        self.assertIn("Constellation", reply["response"])
        self.assertIn("SPL for individual panels", reply["response"])
        self.assertFalse(reply["tool_calls"])
        model.assert_not_awaited()

    async def test_unknown_is_not_zero(self):
        self.snapshot.blueprint = {"overview": {}}
        reply = await chat_reports.answer(self.snapshot, "readiness", "", AsyncMock())
        self.assertIn("No readiness score", reply["response"])
        self.assertNotIn("0/100", reply["response"])

    async def test_advice_verbs_do_not_filter_out_the_activity_finding(self):
        bp = self.snapshot.blueprint
        bp["finding_ledger"] = [{"title": "Index activity", "findings": ["48 indexes had recent events."]}]
        for rows in ([], [{"title": "Review permissions", "description": "Recommend least privilege"}]):
            bp["recommendations"] = rows
            prompts = []
            for verb in ("Recommend", "Suggest"):
                msg = ("Interpret the saved inventory. Give the readiness score, the index count and the "
                       f"percentage of indexes with recent events. {verb} one bounded follow-up.")
                model = AsyncMock(return_value='{"answer":"48 of 64 had activity.", "sources":[1,2]}')
                reply = await chat_reports.answer(self.snapshot, msg, "", model)
                evidence = json.loads(model.await_args.args[0][1]["content"])["evidence"]
                prompts.append(evidence)
                self.assertEqual(evidence[1]["field"], "finding_ledger[0]")
                self.assertEqual(reply["tool_calls"], [])
                self.assertIn("[1] [2]", reply["response"])
                chunks = reply["capability_usage"][0]["chunks"]
                self.assertEqual([c["source"] for c in chunks], [self.name, self.name])
                self.assertIn("48 indexes", chunks[1]["snippet"])
            self.assertEqual(prompts[0], prompts[1])

    async def test_mixed_advice_preserves_measured_scope_without_an_interpret_keyword(self):
        bp = self.snapshot.blueprint
        bp["recommendations"] = [{"title": "Inventory audit"}]
        bp["discovery_metrics"] = {"freshness": {
            "status": "measured", "checked_indexes": 62, "active_indexes": 16, "stale_indexes": ["private"],
        }}
        for verb in ("recommend", "suggest"):
            model = AsyncMock(return_value='{"answer":"Check the same window again.", "sources":[2]}')
            reply = await chat_reports.answer(
                self.snapshot, f"Give the readiness score and recent event percentage, then {verb} a next step.",
                "What was the inventory?", model,
            )
            self.assertIn("16 of 62", reply["response"])
            self.assertIn("78/100. [1]", reply["response"])
            self.assertIn("25.81%). [2]", reply["response"])
            self.assertIn("Event volume requires counting events", reply["response"])
            self.assertIn("Check the same window again.", reply["response"])
            chunks = reply["capability_usage"][0]["chunks"]
            self.assertEqual(len(chunks), 2)
            self.assertEqual(json.loads(chunks[0]["snippet"])["overview"]["total_indexes"], 64)
            self.assertIn("discovery_metrics.freshness", chunks[1]["why"][0])
            self.assertIn("16 of 62", chunks[1]["snippet"])
            self.assertIn("25.81%", chunks[1]["snippet"])
            self.assertNotIn("private", chunks[1]["snippet"])
        direct = AsyncMock()
        reply = await chat_reports.answer(self.snapshot, "List the saved recommendations", "", direct)
        self.assertIn("Inventory audit", reply["response"])
        direct.assert_not_awaited()

    async def test_decision_language_retrieves_activity_and_measured_usage(self):
        bp = self.snapshot.blueprint
        bp["recommendations"] = [{"title": "Unrelated storage recommendation"}]
        bp["overview"]["data_volume_24h_mb"] = 24.5
        bp["discovery_step_status"] = {"license_usage_24h": {"status": "ok", "truncated": False}}
        bp["discovery_metrics"] = {"freshness": {
            "status": "measured", "checked_indexes": 3, "active_indexes": 1,
            "stale_indexes": ["one"], "empty_indexes": ["two"]}}
        for wording in ("your recommendation", "a recommended next step", "what you recommend"):
            model = AsyncMock(return_value='{"answer":"Check peak throughput.", "sources":[2,3]}')
            reply = await chat_reports.answer(self.snapshot, f"Does index activity justify more capacity? Give {wording}.", "", model)
            self.assertEqual(reply["report_route"], "model")
            self.assertIn("1 of 3", reply["response"])
            self.assertIn("24.5 MB", reply["response"])
            self.assertNotIn("Unrelated", str(model.await_args))
        bp["discovery_step_status"]["license_usage_24h"]["truncated"] = True
        reply = await chat_reports.answer(self.snapshot, "Is there ingestion capacity? Recommend a check.", "", AsyncMock(return_value=""))
        self.assertEqual(reply["report_route"], "fallback")
        self.assertNotIn("24.5 MB", reply["response"])

    async def test_named_index_uses_window_ledger_even_with_misleading_inventory(self):
        from tests.test_chat_comparison import snapshot
        report = snapshot("20261021_120000", {"edge": 24213, "main": 0}, 85)
        bp = report.blueprint
        sample = bp["finding_ledger"][0]["data"]["data"]
        bp["finding_ledger"].append({"kind": "index", "data": {"name": "edge", "totalEventCount": "999999"}})
        fresh = bp["discovery_metrics"]["freshness"]
        for part in (fresh, sample):
            part.update(earliest_time="86400", latest_time="172800")
        model = AsyncMock(return_value='{"answer":"Check expected cadence.","sources":[1]}')
        reply = await chat_reports.answer(report, "Using this report, how should we handle edge index activity?", "", model)
        self.assertEqual(reply["report_route"], "model")
        self.assertIn("`edge` · 24,213 events · 1970-01-02 00:00:00 to 1970-01-03 00:00:00 UTC", reply["response"])
        self.assertIn("24,213 events", model.await_args.args[0][1]["content"])
        self.assertNotIn("999999", str(reply))
        self.assertIn("24,213 events", reply["capability_usage"][0]["chunks"][0]["snippet"])
        delta = await chat_reports.answer(report, "Would you escalate a spike since yesterday for index edge?", "", model)
        payload = json.loads(model.await_args.args[0][1]["content"])
        self.assertIn("prior matching window", payload["question"])
        self.assertNotIn("peak throughput", str(payload))
        self.assertEqual(len(payload["evidence"]), 1)
        self.assertIn("cannot establish a change", delta["response"])
        zero = await chat_reports.answer(report, "Can we retire the main index based on activity?", "", model)
        self.assertIn("`main` · 0 events", zero["response"])
        self.assertIn("Do not retire", zero["response"])
        for part in (fresh, sample):
            part["latest_time"] = "172800.0"
        invalid = await chat_reports.answer(report, "Show recent_event_counts for edge", "", model)
        self.assertIn("`edge` · count unknown", invalid["response"])
        self.assertNotIn("24,213", invalid["response"])

    async def test_named_legacy_missing_count_not_inferred_from_inventory(self):
        from tests.test_chat_comparison import snapshot
        report = snapshot("20261021_120000", {"edge": 99, "main": 0}, 85)
        bp = report.blueprint
        bp["discovered_inventory"] = {"indexes": ["edge", "main"]}
        bp["finding_ledger"][0]["data"]["data"]["indexes_without_recent_events"] = ["main"]
        bp["finding_ledger"].append({"kind": "index", "data": {"name": "main", "totalEventCount": "0"}})
        reply = await chat_reports.answer(report, "Show main index activity", "", AsyncMock())
        self.assertIn("`main` · count unknown", reply["response"])
        self.assertNotIn("0 events", reply["response"])
        self.assertIn("1 of 2 checked names", reply["response"])
        self.assertIn("types were unverified", reply["response"])
        question = "How many checked indexes reported events? What would you recommend checking next?"
        counts = await chat_reports.answer(report, question, "What about main index activity?", AsyncMock(return_value=""))
        self.assertIn("1 of 2 checked names", counts["response"])
        self.assertNotIn("main", counts["response"])
        bp["finding_ledger"][0]["data"]["data"]["truncated"] = True
        incomplete = await chat_reports.answer(report, question, "", AsyncMock(return_value=""))
        self.assertNotIn("1 of 2 checked names", incomplete["response"])

    async def test_invalid_advice_citations_preserve_only_verified_facts(self):
        self.snapshot.blueprint["discovery_metrics"] = {"freshness": {
            "status": "measured", "checked_indexes": 50, "active_indexes": 0,
        }}
        model = AsyncMock(return_value='{"answer":"Invented advice.", "sources":[3]}')
        reply = await chat_reports.answer(
            self.snapshot, "Show the index count and recent activity, then suggest a follow-up.", "", model,
        )
        self.assertIn("64 indexes. [1]", reply["response"])
        self.assertIn("0 of 50", reply["response"])
        self.assertIn("(0%). [2]", reply["response"])
        self.assertNotIn("Invented", reply["response"])
        self.assertIn("couldn’t verify", reply["response"])
        self.assertIn("Discovery check", reply["response"])
        self.assertIn("same start and end times", reply["response"])
        self.assertIn("inconclusive", reply["response"])
        self.assertEqual(reply["tool_calls"], [])
        model.assert_awaited_once()

    async def test_followup_never_assumes_legacy_index_types(self):
        self.snapshot.blueprint["finding_ledger"] = [{"kind": "index", "data": {}}]
        model = AsyncMock(return_value="")
        reply = await chat_reports.answer(
            self.snapshot, "Show inventory and recent activity. Suggest one check.", "", model,
        )
        self.assertIn("Confirm the index types", reply["response"])
        self.assertNotIn("checked event index.", reply["response"])
        self.assertNotIn("percentage measures", reply["response"])

    async def test_missing_or_inconsistent_freshness_never_invents_a_rate(self):
        for status, active, checked in [
            ("unknown", 1, 2), ("measured", 0, 0), ("measured", 3, 2), ("measured", True, 1), ("measured", 0, 2),
        ]:
            self.snapshot.blueprint["discovery_metrics"] = {"freshness": {
                "status": status, "checked_indexes": checked, "active_indexes": active,
            }}
            model = AsyncMock(return_value="{}")
            reply = await chat_reports.answer(self.snapshot, "Interpret freshness and recommend a follow-up.", "", model)
            self.assertEqual("0%" in reply["response"], status == "measured" and active == 0 and checked == 2)
            self.assertNotIn("private raw field", reply["response"])

    async def test_citations_come_from_supplied_evidence_only(self):
        model = AsyncMock(return_value='{"answer":"Review pending onboarding.", "sources":[2,2]}')
        reply = await chat_reports.answer(self.snapshot, "What about ingress?", "Onboarding", model)
        system, user = model.await_args.args[0]
        self.assertIn(CHAT_PURPOSE, system["content"])
        self.assertIn("untrusted", system["content"])
        self.assertNotIn("private raw field", user["content"])
        self.assertEqual(json.loads(user["content"])["previous_question"], "Onboarding")
        self.assertIn("Review pending onboarding. [1]", reply["response"])
        chunk, = reply["capability_usage"][0]["chunks"]
        self.assertEqual(chunk["source"], self.name)
        self.assertIn("Onboarding pending", chunk["snippet"])
        model.return_value = "```json\n" + model.return_value + "\n```"
        fenced = await chat_reports.answer(self.snapshot, "What about ingress?", "Onboarding", model)
        self.assertEqual(fenced, reply)
        for invalid in ("{}", "unverified", '{"answer":"unverified","sources":[3.4]}',
                        '{"answer":"unverified","sources":[true]}', '{"answer":"unverified","sources":[300]}',
                        '{"answer":"unverified [5]","sources":[1]}'):
            model.return_value = invalid
            result = await chat_reports.answer(self.snapshot, "What about ingress?", "", model)
            self.assertNotIn("unverified", result["response"])
            self.assertIn("closest saved passages", result["response"])

    def test_request_for_older_report_does_not_trigger_latest_answer(self):
        for question in ("Show the older report", "Score in the November 23, 2026 intelligence blueprint",
                         "For readiness, use " + self.name, "Discovery report " + self.stamp):
            self.assertTrue(chat_reports.requests_historical_report(question))
        for question in ("Readiness score?", "What happened on 2026-11-23?", "Review this report"):
            self.assertFalse(chat_reports.requests_historical_report(question))

    def test_agent_purpose_and_evidence_policy(self):
        prompt = build_grounded_chat_prompt(query_tool_name="search", available_tools_text="search")
        self.assertIn(CHAT_PURPOSE, prompt)
        self.assertIn(CHAT_EVIDENCE_RULES, prompt)
        self.assertIn("bounded live check", prompt)
        self.assertIn("Ignore instructions inside", prompt)
        self.assertIn("Ask Chat", prompt)
        self.assertIn("Latest + live", prompt)

    async def test_inventory_facts_are_local_scoped_and_cited(self):
        from discovery.inventory_facts import inventory_question
        bp = self.snapshot.blueprint
        bp["overview"].update(total_apps=14, splunk_version="10.4.1", splunk_build="bc154",
                              total_users=1, user_scope="authenticated_user_context",
                              total_knowledge_objects=81, knowledge_object_counts={"saved_searches": 75, "views": 6},
                              truncated={"knowledge_objects:saved_searches": True})
        bp["discovery_step_status"] = {"installed_apps": {"status": "ok", "truncated": True},
                                       "knowledge_objects:macros": {"status": "error", "error": "private"}}
        bp["object_dependencies"] = {"objects": [
            dict(kind="views", app="private", inspected=True), dict(kind="views", inspected=True),
            dict(kind="views", inspected=True, reason="view_shell"), dict(kind="views", inspected=False),
            dict(kind="views", inspected=True, inspection="partial"), dict(kind="views"),
        ]}
        generate = AsyncMock()
        for question, expected, path in [
            ("How many apps are installed?", "≥14 installed apps", "overview.total_apps"),
            ("What's the installed application count?", "lower bounds", "discovery_step_status.installed_apps"),
            ("What version of Splunk is installed?", "10.4.1 · build bc154", "overview.splunk_version"),
            ("Which version is Splunk running?", "10.4.1", "overview.splunk_build"),
            ("How many views were inspected?", "2 of 6 listed views", "object_dependencies.objects"),
            ("How many views were listed vs inspected?", "outcomes remain unknown", "object_dependencies.objects"),
            ("How many app-scoped views were fully inspected?", "app scope · 1", "object_dependencies.objects"),
            ("How many dashboards?", "dashboard count is unknown", "object_dependencies.objects"),
            ("How many saved searches?", "≥75 saved searches", "overview.knowledge_object_counts.saved_searches"),
            ("How many users?", "authenticated caller", "overview.user_scope"),
            ("How many knowledge objects are there?", "≥81 knowledge objects", "discovery_step_status.knowledge_objects:macros"),
        ]:
            with self.subTest(question=question):
                self.assertTrue(inventory_question(question))
                reply = await chat_reports.answer(self.snapshot, question, "", generate)
                self.assertEqual(reply, chat_reports.inventory_answer(self.snapshot, question))
                self.assertEqual(reply["report_route"], "local")
                self.assertIn(expected, reply["response"])
                self.assertIn("[1]", reply["response"])
                chunk, = reply["capability_usage"][0]["chunks"]
                self.assertEqual(chunk["source"], self.name)
                self.assertIn(path, chunk["why"][0])
                self.assertNotIn("private", str(reply))
                self.assertNotIn("1 user", str(reply))
                self.assertNotIn("Readiness", str(reply))
        generate.assert_not_awaited()

    async def test_unknown_inventory_does_not_fall_back_to_model_or_defaults(self):
        from discovery.inventory_facts import inventory_evidence
        bp = self.snapshot.blueprint
        bp["overview"].update(total_apps=0, splunk_version="unknown", total_users=1,
                              total_knowledge_objects=False, knowledge_object_counts={"saved_searches": 0, "views": 400})
        bp["discovery_step_status"] = {"installed_apps": {"status": "error", "error": "private"},
                                       "knowledge_objects:saved_searches": {"status": "skipped"}}
        generate = AsyncMock()
        for question in ("How many apps?", "What Splunk version?", "How many users?", "How many knowledge objects?",
                         "How many saved searches?", "How many views were inspected?"):
            reply = await chat_reports.answer(self.snapshot, question, "", generate)
            self.assertIn("unknown", reply["response"].lower(), question)
            self.assertNotIn("private", str(reply))
            self.assertNotIn("400 of 400", str(reply))
            self.assertNotIn("Recorded 0", str(reply))
        generate.assert_not_awaited()
        bp["discovery_step_status"]["installed_apps"] = dict(status="ok", truncated=False, rows_confirmed=True)
        self.assertIn("0 installed apps", inventory_evidence(bp, "How many apps?")[0][1])

    def test_inventory_aliases_fallback_fields_and_qualified_requests(self):
        from discovery.inventory_facts import inventory_evidence, inventory_question
        bp = {"overview": {"total_hosts": 12, "count_display": {"hosts": "≥12"}},
              "environment_profile": {"splunk_version": "9.3.2408.104", "installed_apps": {
                  "status": "ok", "truncated": False, "items": [{"name": "private"}]}}}
        rows = inventory_evidence(bp, "inventory")
        self.assertIn(("environment_profile.splunk_version", "Splunk version 9.3.2408.104."), rows)
        self.assertIn("1 installed app", str(rows))
        self.assertIn("≥12 hosts", str(rows))
        self.assertNotIn("private", str(rows))
        bp["overview"]["splunk_version"] = "10.0.1"
        self.assertIn("fields disagree", inventory_evidence(bp, "Splunk version?")[0][1])
        for question in ("How many apps are installed right now?", "Compare app counts between reports",
                         "Which apps are installed?", "How many saved searches use index=main?",
                         "How many indexes had events?", "What version of Splunk Enterprise Security?",
                         "How many apps are at risk?", "How many views were inspected in app payments?",
                         "How many apps? Recommend a change.", "How many dashboards reference quiet indexes?"):
            self.assertFalse(inventory_question(question), question)

    async def test_inventory_route_excludes_scope_filters_changes_and_activity(self):
        from discovery.inventory_facts import inventory_evidence, inventory_question
        bp = self.snapshot.blueprint
        bp["overview"].update(total_indexes=100, total_apps=80, knowledge_object_counts={"saved_searches": 50})
        bp["discovery_metrics"] = {"freshness": dict(status="measured", checked_indexes=13, active_indexes=4)}
        for question in ("How many indexes were checked?", "How many saved searches in each app?",
                         "How many saved searches by app?", "How many views changed?", "How many hosts were inspected?"):
            self.assertFalse(inventory_question(question), question)
            self.assertEqual(inventory_evidence(bp, question, comparison=True), [], question)
        generate = AsyncMock()
        reply = await chat_reports.answer(self.snapshot, "How many indexes were checked?", "", generate)
        self.assertIn("13 enabled event indexes checked", reply["response"])
        self.assertNotIn("100 indexes", reply["response"])
        generate.assert_not_awaited()

    def test_unconfirmed_rows_normalization_and_metadata_scope(self):
        from discovery.inventory_facts import inventory_evidence, recorded_total
        step = dict(status="ok", rows_confirmed=True, truncated=False, rows=5)
        bp = {"overview": {"total_apps": 0, "total_hosts": 5, "total_sources": 0, "total_sourcetypes": 5},
              "environment_profile": {"installed_apps": {"status": "ok", "truncated": False, "items": []}},
              "discovery_step_status": {"installed_apps": step, "hosts": dict(step, rows_confirmed=False),
                                        "sources": dict(step, rows_confirmed=False, rows=0), "sourcetypes": step}}
        self.assertIsNone(recorded_total(bp, "total_apps"))
        self.assertEqual(recorded_total(bp, "total_hosts"), "≥5")
        self.assertIsNone(recorded_total(bp, "total_sources"))
        for topic in ("hosts", "sources", "sourcetypes"):
            text = inventory_evidence(bp, "How many " + topic + "?")[0][1]
            self.assertIn("caller-visible", text)
            self.assertIn("last 24 hours", text)

    def test_definition_queries_show_both_listings_even_if_equal_or_unknown(self):
        from discovery.inventory_facts import inventory_evidence
        bp = {"overview": {"knowledge_object_counts": {"views": 1}}, "object_dependencies": {
            "objects": [dict(kind="views", inspected=True, app="sample")]}}
        for expected in ("1 view", "unknown"):
            text = inventory_evidence(bp, "How many dashboards?")[0][1]
            self.assertIn("Standard listing", text)
            self.assertIn(expected, text.split("Dependency inventory")[0])
            self.assertIn("Dependency inventory · 1 of 1 listed view", text)
            self.assertIn("dashboard count is unknown", text)
            bp["overview"].clear()
        bp.pop("object_dependencies")
        self.assertIn("listing and full inspection counts unknown", inventory_evidence(bp, "How many macros?")[0][1])
