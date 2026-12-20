import asyncio
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import web_app as app
import spl_cards as cards

BUCKET_QUERY = ("| dbinspect index=*\n"
                "| stats sum(sizeOnDiskMB) as sizeOnDiskMB by index\n"
                "| sort 0 - sizeOnDiskMB\n| head 10")


def search(query, start="-1h", end="now", **kwargs):
    return cards.CardSearch(query=query, earliest=start, latest=end, **kwargs)


def reply(rows, **flags):
    return {"result": {"structuredContent": {"results": rows, **flags}}}


class SplCardTests(unittest.TestCase):
    def test_all_time_newest_event_uses_explicit_bounded_selection(self):
        pipeline = "\n| sort 0 - _time\n| head 1"
        for inline in ("earliest=0", "earliest=0 latest=now", "EARLIEST = 0 LATEST = NOW"):
            query = "search index=_introspection " + inline + pipeline
            result = self.dispatch(["query","earliest_time","latest_time","row_limit"],
                                   query=query, start="-30d", response=reply([{"_time":"1234", "_raw":"private"}]))
            self.post.assert_awaited_once()
            args = self.post.await_args.kwargs["json"]["params"]["arguments"]
            self.assertEqual(args["query"], "search index=_introspection | sort 0 - _time\n| head 1")
            self.assertEqual(int(args["latest_time"])-int(args["earliest_time"]), 30*86400)
            self.assertEqual(args["row_limit"], 500)
            data = json.loads(result.body)
            self.assertEqual(data["query"], args["query"])
            self.assertEqual(data["rows"], [{"_time":"1234"}])
            self.assertTrue(data["omitted"])

    def test_single_duration_must_match_and_ambiguous_time_is_refused(self):
        args = cards.prepare(search("index=main earliest=-1h | stats count"), 1800000000)
        self.assertEqual(args["query"], "index=main | stats count")
        self.assertEqual(args["earliest_time"],"1799996400")
        for q in ("index=x earliest=-2h", "index=x earliest=0 earliest=0", "index=x latest=now earliest=0",
                  "index=x earliest=0 latest=-1d", "index=x earliest=0 latest=1234",
                  "index=x earliest=0 | search latest=now", 'index=x "text earliest=0 here"',
                  "index=x | search earliest=0", "index=x earliest=0 | outputlookup test"):
            with self.subTest(q=q), self.assertRaises(HTTPException):
                cards.prepare(search(q), 1800000000)
        for start, end in (("0","now"), ("-31d","now"), ("100","300")):
            with self.assertRaises(HTTPException):
                cards.prepare(search("index=x earliest=0",start,end), 1800000000)

    def test_pin_window_and_lift_matching_inline_time(self):
        for query in ("index=_internal earliest=-1h latest=now\n| stats count",
                      "search index=main | timechart count", "| tstats count where index=* by index"):
            args = cards.prepare(search(query), 1800000000)
            self.assertEqual(int(args["earliest_time"]), 1799996400)
            self.assertEqual(args["latest_time"], "1800000000")
            self.assertNotIn("earliest=", args["query"])
        args = cards.prepare(search("index=web | table host", "400", "600"), 1000)
        self.assertEqual(args["earliest_time"], "400")
        self.assertEqual(args["latest_time"], "600")

    def test_only_scoped_read_only_pipelines(self):
        for q in ("index=YOUR_EVENT_INDEX", "index=INDEX_1", "index=$index$", "| savedsearch example",
                  "index=x | outputlookup out.csv", "index=x | `macro`", "index=x | unknown",
                  "index=x [search index=y]", "index=x earliest=-2h latest=now", "index=x _index_earliest=-5d",
                  "index=x latest=now", "index=x earliest=-1h latest=now earliest=-30d", "index=x | search earliest=-1h",
                  "index=x | stats count | collect index=out", "search *", "index=x | map search=other"):
            with self.subTest(q=q), self.assertRaises(HTTPException):
                cards.prepare(search(q), 1800000000)
        for start,end in [("-31d","now"),("-1d","999"),("120","100"),("120","5000"),("0","now")]:
            with self.assertRaises(HTTPException):
                cards.prepare(search("index=x",start,end),1000)

    def test_limits_and_sensitive_fields(self):
        rows = [{"_raw":"private","password":"private","internal_token":"private","value":n,
                 "overflow":"x"*513, "nested":["private"]} for n in range(530)]
        out = cards.result_data(reply(rows, total_rows=600), {"tool":"splunk_run_query"})
        self.assertTrue(out["partial"] and out["limited"] and out["omitted"])
        self.assertEqual(len(out["rows"]),500)
        self.assertNotIn("private",str(out))
        self.assertEqual(out["rows"][0]["value"],0)
        with self.assertRaises(HTTPException):
            cards.result_data({"result":{"isError":True}}, {"tool":"x"})
        self.assertEqual(cards.result_data(reply([]), {"tool":"x"})["rows"],[])

    def test_original_identity_and_workspace_required(self):
        request = SimpleNamespace(headers={"X-Discovery-Workspace":"changed"})
        with patch.object(app,"require_analyst_or_admin_user",return_value={}), \
                patch.object(app,"resolve_effective_runtime_config"), \
                patch.object(app,"_chat_search_binding",return_value=["caller","old","identity"]), \
                patch.object(app,"execute_mcp_tool_call") as execute, self.assertRaises(HTTPException) as err:
            asyncio.run(app.run_spl_card(request,search("index=x | stats count")))
        self.assertEqual(err.exception.status_code,409)
        execute.assert_not_awaited()

    def dispatch(self, keys, change=False, response=None, query="index=web | stats count", inventory=False, **options):
        config = SimpleNamespace(mcp=SimpleNamespace(url="https://example.invalid", token="", verify_ssl=True))
        context = [(config,"scope"), (config,"changed" if change else "scope")]
        tool = "splunk_get_indexes" if inventory else "splunk_run_query"
        catalog = {"schemas":{tool:{"properties":{k:{} for k in keys}}}}
        with patch.object(app,"_chat_search_context",side_effect=context), \
                patch.object(app,"get_cached_mcp_tool_metadata",return_value=catalog), \
                patch.object(app,"discover_mcp_tools",return_value={tool}), \
                patch.object(app,"maybe_record_rag_spl_query_feedback") as record, \
                patch.object(app.httpx,"AsyncClient") as client:
            self.post = client.return_value.__aenter__.return_value.post
            self.post.return_value = SimpleNamespace(status_code=200,json=lambda:response or reply([{"count":10}]))
            try:
                if inventory:
                    return asyncio.run(app.current_card_index_sizes(None))
                return asyncio.run(app.run_spl_card(None,search(query,**options)))
            finally:
                record.assert_not_called()

    def test_bucket_size_pipeline_dispatched_verbatim(self):
        response = self.dispatch(["query","earliest_time","latest_time","row_limit"], start="-15m",
                                 query=BUCKET_QUERY, response=reply([{"index":"main","sizeOnDiskMB":"123.7","path":"omit"}]))
        self.post.assert_awaited_once()
        args = self.post.await_args.kwargs["json"]["params"]["arguments"]
        self.assertEqual(args["query"],BUCKET_QUERY)
        self.assertEqual(int(args["latest_time"])-int(args["earliest_time"]),900)
        self.assertEqual(args["row_limit"],500)
        data = json.loads(response.body)
        self.assertEqual(data["storage"], "buckets")
        self.assertEqual(data["rows"], [{"index":"main","sizeOnDiskMB":"123.7"}])
        self.assertTrue(data["omitted"])

    def test_dbinspect_scope_and_projection(self):
        simple = "| dbinspect index=_internal | stats sum(sizeOnDiskMB) by index"
        self.assertEqual(cards.prepare(search(simple),1800000000)["query"],simple)
        pattern = cards.BUCKET_SEARCH.fullmatch(simple)
        data = cards.result_data(reply([{"index":"main", "sum(sizeOnDiskMB)":17}]),
                                 {"tool":"splunk_run_query"}, bucket_search=pattern)
        self.assertEqual(data["columns"], ["index","sum(sizeOnDiskMB)"])
        with self.assertRaises(HTTPException):
            cards.result_data(reply([{"path":"omit"}]), {"tool":"splunk_run_query"}, bucket_search=pattern)
        for query in ("| dbinspect index=*", "| dbinspect index=* | table path",
                      simple.replace(" by index"," as index by index"),
                      simple.replace("index=_internal",""), simple.replace("index=_internal","index=* span=1h"),
                      simple.replace("sizeOnDiskMB","path"), simple+" | outputlookup x",
                      simple+" | eval x=1", simple+" | stats count", simple+" | rest /services/data/indexes"):
            with self.subTest(q=query), self.assertRaises(HTTPException):
                cards.prepare(search(query),1800000000)

    def test_inventory_projects_sorted_sizes_without_search_or_time_arguments(self):
        payload = reply([{"name":"a","currentDBSizeMB":"0","ignored":"exclude"},
                         {"name":"b","currentDBSizeMB":"235.99"},{"name":"c","currentDBSizeMB":"NaN"},
                         {"name":"d","currentDBSizeMB":-1},{"name":"e"}])
        response = self.dispatch(["count","offset"],inventory=True,response=payload)
        self.post.assert_awaited_once()
        self.assertEqual(self.post.await_args.kwargs["json"]["params"],
                         {"name":"splunk_get_indexes","arguments":{"count":500}})
        data = json.loads(response.body)
        self.assertEqual(data["rows"],[{"index":"b","currentDBSizeMB":235.99},{"index":"a","currentDBSizeMB":0}])
        self.assertTrue(data["partial"])
        self.assertEqual(data["skipped"],3)
        self.assertNotIn("query",data)
        self.assertEqual(response.headers["cache-control"],"no-store")

    def test_inventory_preserves_federated_names_but_not_arbitrary_identifiers(self):
        data = cards.inventory_data(reply([{"name":"federated:orders","currentDBSizeMB":"0"},
                                           {"name":"example:orders","currentDBSizeMB":"1"}]), "get_indexes")
        self.assertEqual(data["rows"], [{"index":"federated:orders","currentDBSizeMB":0}])
        self.assertEqual(data["skipped"], 1)
        self.assertEqual(data["federated"], 1)

    def test_inventory_limits_and_connection_change(self):
        with self.assertRaises(HTTPException):
            self.dispatch(["offset"],inventory=True)
        self.post.assert_not_called()
        with self.assertRaises(HTTPException) as changed:
            self.dispatch(["count"],change=True,inventory=True)
        self.assertEqual(changed.exception.status_code,409)
        data=cards.inventory_data(reply([{"name":"main","currentDBSizeMB":1}]*501),"get_indexes")
        self.assertTrue(data["limited"] and data["duplicates"] and data["partial"])
        self.assertEqual(len(data["rows"]),500)

    def test_single_dispatch_and_no_result_caching(self):
        response = self.dispatch(["query","earliest","latest","count"])
        self.post.assert_awaited_once()
        args = self.post.await_args.kwargs["json"]["params"]["arguments"]
        self.assertEqual(args["count"],500)
        data = json.loads(response.body)
        self.assertEqual(data["earliest"],args["earliest"])
        self.assertEqual(data["rows"],[{"count":10}])
        self.assertEqual(response.headers["cache-control"],"no-store")

    def test_incompatible_connections_do_not_dispatch(self):
        for keys in ([],["query","count"],["query","earliest","latest"]):
            with self.assertRaises(HTTPException):
                self.dispatch(keys)
            self.post.assert_not_called()
        with self.assertRaises(HTTPException):
            self.dispatch(["query","earliest","latest","count"],app="sales")
        self.post.assert_not_called()

    def test_connection_changed_or_unconfirmed_never_retries(self):
        for args in ({"change":True},{"response":{"error":{"message":"unknown tool","code":-32601}}}):
            with self.assertRaises(HTTPException):
                self.dispatch(["query","earliest","latest","count"],**args)
            self.post.assert_awaited_once()
