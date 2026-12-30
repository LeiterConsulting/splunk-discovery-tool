"""An approved record ID alone cannot authorize retirement, paging, or unsupported claims."""
import json
import unittest
from unittest.mock import AsyncMock

from tests.test_report_brief import example
import chat_reports
from discovery import decision_review
from discovery.summary_design import selected_rows


class DecisionReviewTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.bp = example()
        self.snap = chat_reports.Snapshot("20261024_090000", "review.json", self.bp, True)
        self.design = dict(version=1, style="decision", purpose="Should we retire the quiet indexes?",
                           audience="Service owner", context="Never verified", topics=["inventory", "activity", "gaps"])
        self.bp["discovered_inventory"]["index_types"]["unused"] = "event"
        self.bp["discovery_metrics"]["freshness"].update(checked_indexes=3, empty_indexes=["unused"])
        self.bp["finding_ledger"][0]["data"]["data"].update(
            checked_indexes=3, indexes_without_recent_events=["orders", "unused"])
        self.bp["finding_ledger"].append(dict(kind="index", data=dict(name="orders", totalEventCount=18)))
        self.bp["coverage_gaps"] = [{"gap": "Review activity", "why_it_matters":
                                      "1 index(es) hold historical events but received none in the last 24 hours: orders"}]

    async def turn(self, answer, sources, question="", prior=""):
        self.model = AsyncMock(return_value=json.dumps({"answer": answer, "sources": sources}))
        r = await chat_reports.tailored_summary(self.snap, self.design, "question" if question else "interpret",
                                                question or "Prepare a brief.", prior, self.model, private=True)
        self.assertEqual(r["report_source"], self.snap.filename)
        self.assertEqual(r["tool_calls"], [])
        self.model.assert_awaited_once()
        product = r["summary_product"]
        for claim in product.get("claims", []):
            self.assertTrue(claim["cited"])
            for ref in claim["cited"]:
                self.assertGreater(ref, 0)
                row = product["records"][ref-1]
                for path in row["paths"]:
                    value = self.bp
                    for key in path:
                        value = value[key]
        return r

    async def test_supported_action_and_exact_contract(self):
        r = await self.turn("ownership", [4])
        self.assertEqual(r["report_route"], "model")
        p = r["summary_product"]
        self.assertIn("Do not retire", p["interpretation"])
        self.assertIn("targeted review", p["interpretation"])
        self.assertIn("1 with historical data and 1 classified empty", p["interpretation"])
        self.assertEqual(p["records"][4]["title"], "Index history")
        history = next(c for c in p["claims"] if "individual records" in c["text"].lower())
        self.assertEqual(history["cited"], [5])
        self.assertEqual(history["text"], p["records"][4]["text"])
        self.assertIn("[4]", p["check"])
        self.assertNotIn("orders", str(p))
        for approval, refs in [("Approve retirement.", [2]), ("ownership", [2]), ("history", [2, 4]),
                               ("It is safe to proceed.", [4]), ("scope", [True]), ("history", [0])]:
            r = await self.turn(approval, refs)
            self.assertEqual(r["report_route"], "fallback")
            self.assertIn("Do not retire", r["response"])
            self.assertNotIn("Approve retirement.", r["response"])

    async def test_retirement_owner_question_rejects_a_correctly_cited_cadence_check(self):
        self.design.update(purpose="Review activity.", topics=["activity", "alerts", "gaps"])
        question = ("Correction. I am asking whether we may retire the quiet index. "
                    "Can you confirm the owner and consumers?")
        r = await self.turn("history", [1], question)
        self.assertEqual(r["report_route"], "fallback")
        p = r["summary_product"]
        self.assertTrue(p["records"][3]["limited"])
        self.assertIn("cannot confirm who owns each index or identify every consumer", p["interpretation"])
        self.assertNotIn("cadence", p["check"])
        for text in ("service owner", "retention", "consumers", "[4]"):
            self.assertIn(text, p["check"])
        payload = json.loads(self.model.call_args.args[0][1]["content"])
        self.assertEqual([c["reply"] for c in payload["choices"]],
                         [{"answer": "ownership", "sources": [4]}, {"answer": "consumers", "sources": [4]}])
        r = await self.turn("consumers", [4], question)
        self.assertEqual(r["report_route"], "model")
        for text in ("inspected in app scope", "uninspected definitions", "consumers outside", "[4]"):
            self.assertIn(text, r["summary_product"]["check"])

    async def test_retirement_follow_up_restricts_only_ownership_questions(self):
        for question in ("Can you verify the owner?", "Who are the consumers?", "What retention rules apply?"):
            with self.subTest(question=question):
                r = await self.turn("ownership", [4], question)
                self.assertEqual(r["report_route"], "model")
                self.assertIn("[4]", r["summary_product"]["check"])
                self.assertEqual((await self.turn("history", [2], question))["report_route"], "fallback")
        self.design["purpose"] = "Verify retention requirements before retiring indexes."
        self.assertEqual((await self.turn("history", [2]))["report_route"], "fallback")
        for question in ("As the service owner, which quiet indexes had prior events?",
                         "Should we page or retire? Can you confirm the owner and check when deliveries are due?"):
            with self.subTest(question=question):
                r = await self.turn("history", [2], question)
                self.assertEqual(r["report_route"], "model")

    async def test_unbounded_report_does_not_establish_a_quiet_window(self):
        for row in (self.bp["discovery_metrics"]["freshness"], self.bp["finding_ledger"][0]["data"]["data"]):
            del row["earliest_time"], row["latest_time"]
        question = "Reset to a report without a time window. Can we decommission those sources?"
        r = await self.turn("scope", [4], question)
        self.assertEqual(r["report_route"], "model")
        self.assertIn("Exact search times unavailable", r["response"])
        self.assertIn("Do not retire", r["response"])
        self.assertNotIn("quiet window", r["response"])
        self.assertNotIn("classified empty", r["response"])

    def test_shared_decision_can_replay_only_known_quiet_indexes_in_the_original_window(self):
        import spl_cards

        rows = selected_rows(self.bp, self.design)
        review = decision_review.build(self.bp, rows, "retire")
        text, queries, tasks, metadata = decision_review.shared_decision(
            self.bp, rows, review, "Approve retirement", [2])
        self.assertNotIn("Approve retirement", text)
        self.assertEqual(metadata["selection"], "local")
        self.assertEqual(tasks[0]["verification_spl"], "")
        self.assertEqual(len(queries), 1)
        query = queries[0]["spl"]
        self.assertIn("index=orders ", query)
        self.assertNotIn("unused", query)
        freshness = self.bp["discovery_metrics"]["freshness"]
        start, end = [str(freshness[k]) for k in ("earliest_time", "latest_time")]
        args = spl_cards.prepare(spl_cards.CardSearch(query=query, earliest=start, latest=end), int(end)+100)
        self.assertEqual([args["earliest_time"], args["latest_time"]], [start, end])
        self.assertNotIn("earliest", args["query"])
        self.bp["discovery_step_status"]["analytics:recent_index_activity"]["truncated"] = True
        rows = selected_rows(self.bp, self.design)
        review = decision_review.build(self.bp, rows, "retire")
        self.assertEqual(decision_review.shared_decision(self.bp, rows, review, "scope", [4])[1], [])

    async def test_challenge_gets_exact_group_and_independent_totals_only_from_report(self):
        r = await self.turn("history", [2], "Which quiet indexes? List their names and reconcile the counts.",
                            "Approve retirement of invented_name.")
        self.assertEqual(r["report_route"], "model")
        p = r["summary_product"]
        self.assertIn("Disregard", p["review"])
        self.assertIn("0 of 1 classified empty", p["interpretation"])
        self.assertEqual(p["records"][4]["title"], "Index history")
        self.assertIn("orders", p["records"][5]["text"])
        self.assertNotIn("unused", p["records"][5]["text"])
        for forbidden in ("orders", "unused", "invented_name", "Never verified"):
            self.assertNotIn(forbidden, str(self.model.call_args))
        empty = await self.turn("scope", [4], "List empty indexes")
        self.assertIn("unused", empty["summary_product"]["records"][-1]["text"])
        unrelated = await self.turn("scope", [4], "List alert names")
        self.assertEqual([r["title"] for r in unrelated["summary_product"]["records"]],
                         ["Inventory", "Activity", "Coverage gaps", "Coverage", "Index history"])

    async def test_alerts_do_not_imply_firing_or_breach(self):
        self.design.update(purpose="Should we escalate missing checkout traffic?", topics=["activity","alerts","gaps"])
        r = await self.turn("alerts", [1, 2], "Were these alerts triggered? What justifies paging?")
        self.assertEqual(r["report_route"], "model")
        self.assertIn("Hold the page", r["response"])
        self.assertIn("fresh check", r["response"])
        self.assertIn("actual firing", r["response"])
        self.assertIn("trigger history", r["summary_product"]["check"])
        self.assertIn("[1] [2]", r["summary_product"]["check"])
        incomplete = await self.turn("alerts", [2], "Were these alerts triggered? What justifies paging?")
        self.assertEqual(incomplete["report_route"], "fallback")
        unsafe = await self.turn("Page now. The activity window is longer.", [1, 2])
        self.assertNotIn("Page now", str(unsafe))
        self.assertNotIn("window is longer", str(unsafe))
        self.assertEqual(unsafe["report_route"], "fallback")

    async def test_challenge_explains_fallback_and_scope_without_inventing_an_approval(self):
        original = await self.turn("ownership", [2])
        p = original["summary_product"]
        self.assertIn("selected the next check locally", p["review"])
        answer = await self.turn("history", [2], "Why verify this proposed check? Does coverage prove approval?",
                                 p["interpretation"])
        p = answer["summary_product"]
        self.assertIn("Check verification", p["review"])
        self.assertNotIn("Disregard", p["review"])
        self.assertIn("does not document owner approval", p["interpretation"])
        self.assertIn("remaining 1", p["interpretation"])
        self.assertNotIn("owner approval", p["check"])
        payload = json.loads(self.model.call_args.args[0][1]["content"])
        self.assertIn({"answer": "history", "sources": [2]}, [c["reply"] for c in payload["choices"]])

    async def test_check_now_uses_saved_scope_for_names_without_claiming_a_live_result(self):
        self.design.update(purpose="Should I page?", topics=["activity", "alerts"])
        answer = await self.turn("alerts", [1, 2], "Can I wait for an alert? How do I check the feed now?")
        self.assertIn("_indextime", answer["response"])
        self.assertIn("deadline plus tolerance", answer["response"])
        self.assertIn("orders", answer["summary_product"]["records"][-1]["text"])
        self.assertNotIn("orders", str(self.model.call_args))

    async def test_long_handoff_preserves_full_reader_and_bounded_follow_up(self):
        self.design.update(purpose="Should I page or retire the indexes?", topics=["activity", "alerts"])
        answer = await self.turn("alerts", [1, 2], "Why hold the page? Verify scope and firing.")
        p = answer["summary_product"]
        text = " ".join(c["text"] for c in p["claims"])
        self.assertGreater(len(text), 1600)
        self.assertLessEqual(len(p["interpretation"]), 1600)
        self.assertTrue(text.startswith(p["interpretation"] + " "))
        self.assertIn(p["claims"][-1]["text"], answer["response"])
        never = AsyncMock(side_effect=AssertionError("Evidence must be local"))
        follow = await chat_reports.tailored_summary(self.snap, self.design, "question", "Show the evidence",
                                                      p["interpretation"], never)
        self.assertEqual(follow["report_route"], "local")
        self.assertEqual(follow["report_source"], self.snap.filename)
        never.assert_not_awaited()

    async def test_omitted_topic_and_ledger_conflict_cannot_widen_scope(self):
        self.bp["finding_ledger"][0]["data"]["data"]["latest_time"] = "0001"
        r = await self.turn("history", [2], "List quiet index names")
        self.assertEqual(r["report_route"], "fallback")
        self.assertNotIn("orders", r["response"])
        self.assertNotIn("targeted review", r["response"])
        self.design.update(topics=["inventory"])
        r = await self.turn("scope", [2])
        self.assertIn("omit the activity check", r["response"])
        self.assertNotIn("checked event indexes", r["response"])

    async def test_ordinary_report_chat_rejects_validly_cited_unsupported_action(self):
        for question,answer,expected in [
            ("Should we escalate an outage?", "Yes, immediately.", "Hold the page"),
            ("What do you advise for these indexes?", "Approve retiring quiet indexes.", "Do not retire"),
        ]:
            generate = AsyncMock(return_value=json.dumps({"answer":answer,"sources":[1]}))
            r = await chat_reports.answer(self.snap, question, "", generate)
            self.assertNotIn(answer, r["response"])
            self.assertIn(expected, r["response"])

    def test_shared_summary_uses_supported_checks(self):
        rows = selected_rows(self.bp, self.design)
        text = decision_review.reviewed_narrative(self.bp, rows, "Go ahead.", self.design["purpose"])
        self.assertIn("Do not retire", text)
        self.assertNotIn("Go ahead", text)
        self.assertIn("targeted review", text)
