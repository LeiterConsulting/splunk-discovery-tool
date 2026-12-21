"""The optional inventory must not turn missing evidence into asserted coverage."""
import json
import sys
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from discovery.companion_objects import collect, _read_kind
from discovery.engine import DiscoveryEngine
from discovery_dependencies import MAX_VIEW, PAGE_SIZE, TOOL, project, project_detail
from workbench.comparison import compare_graphs
from workbench.environment import capture, inspect_report, inventory_coverage, relationships, unresolved_views, view_breakdown


def ko(kind, name="report", **data):
    return {"kind": "knowledge_object", "data": {"ko_type": kind, "name": name, **data}}


def row(i=1):
    return {"key": f"{i:064x}", "name": f"view{i}", "app": "pay", "state": "inspected",
            "refs": [["index", "orders"]], "disabled": False}


def page(n=1, offset=0):
    return {"schema_version": "1", "principal": "alex", "kind": "views", "offset": offset,
            "total": n, "results": [row(i+1) for i in range(offset, min(n, offset + PAGE_SIZE))]}


class ProjectionTests(unittest.TestCase):
    def test_unresolved_views_are_bounded_original_positions_under_verified_scope(self):
        def view(reason, state):
            return dict(kind="views", name="Example", app="ops", reason=reason, inspection=state,
                        inspected=state=="inspected", definition="private")
        graph = {"sources": {"views": {"status": "ok", "listed": 15}}, "objects": [
            view("view_shell", "unavailable"), view("no_search", "unavailable"), view(None, "inspected"),
            view("missing_sources", "partial"), *[view("private", "partial") for _ in range(11)]]}
        self.assertEqual(view_breakdown(inventory_coverage(graph)[0]["views"]),
                         {"listed": 15, "inspected": 1, "view_shell": 1, "no_search": 1, "unresolved": 12})
        entries = unresolved_views(graph)
        self.assertEqual([entry["position"] for entry in entries], list(range(3, 13)))
        self.assertEqual(entries[0]["reason"], "Studio source map missing")
        self.assertNotIn("private", str(entries))
        graph["sources"]["views"]["status"] = "unverified"
        self.assertEqual(unresolved_views(graph)[0]["position"], 0)
        self.assertEqual(view_breakdown(inventory_coverage(graph)[0]["views"])["unresolved"], 14)

    def test_nested_acl_and_exact_alert_attribution(self):
        alert = ko("alerts", search="index=orders")
        saved = ko("saved_searches", search="index=orders", acl={"app": "pay"})
        report = capture([alert, saved], saved_complete=True)
        self.assertEqual(report["objects"][0]["app"], "pay")
        self.assertEqual(report["objects"][0]["attribution"], "saved_search_exact")
        self.assertNotIn("index=orders", json.dumps(report))
        for others, complete in [([saved], False), ([saved, saved], True),
                                 ([ko("saved_searches", app="pay", search="index=sales")], True),
                                 ([ko("saved_searches", app="pay", search="index=orders", acl={"app": "sales"})], True)]:
            self.assertEqual(capture([alert, *others], saved_complete=complete)["objects"][0]["app"], "(unassigned)")
        pinned = ko("alerts", search="index=orders", app="other")
        self.assertEqual(capture([saved, pinned], saved_complete=True)["objects"][1]["app"], "other")
        conflict = ko("alerts", search="index=orders", app="other", acl={"app":"different"})
        self.assertEqual(capture([saved, conflict], saved_complete=True)["objects"][1]["app"], "(unassigned)")

    def test_structured_view_searches_only(self):
        doc = {"title": "index=title", "dataSources": {
            "base": {"type": "ds.search", "options": {"query": "index=orders"}},
            "ref": {"type": "ds.savedSearch", "options": {"ref": "Order count"}},
            "fake": {"type": "ds.test", "options": {"query": "index=fiction"}}}}
        view = "<dashboard><definition><![CDATA[" + json.dumps(doc) + "]]></definition></dashboard>"
        self.assertEqual(project("views", {"xml": view}),
                         ("inspected", [("index", "orders"), ("saved_searches", "Order count")]))
        form = '<form><search><query><![CDATA[index=prod]]></query></search><search ref="S"/></form>'
        self.assertEqual(project("views", {"eai:data": form})[1], [("index", "prod"), ("saved_searches", "S")])
        doc["dataSources"]["base"]["type"] = "ds.spl2"
        state, refs = project("views", {"xml": json.dumps(doc)})
        self.assertEqual(state, "partial")
        self.assertNotIn(("index", "orders"), refs)

    def test_spl2_static_sources_are_narrow_and_bounded(self):
        def inspect(*queries):
            sources = {str(i): {"type": "ds.spl2", "options": {"query": q}}
                       for i, q in enumerate(queries)}
            return project_detail("views", {"xml": json.dumps({"dataSources": sources})})

        wrapper = 'spl1 ' + json.dumps('| inputlookup "ops.csv" | where msg="index=fake" | stats count')
        generator = '| makeresults count=10 | stats count() AS generated_rows'
        self.assertEqual(inspect(wrapper, generator), ("inspected", [("lookups", "ops.csv")], None))
        self.assertEqual(inspect(generator), ("inspected", [], None))
        self.assertEqual(inspect('spl1 "search index=prod"'), ("inspected", [("index", "prod")], None))
        for other in ('from main', 'index=prod', 'spl1 "index=bad" | stats count', 'spl1 "bad',
                      'spl1 ""', 'spl1 "$token$" + "index=bad"', None, {'query': wrapper},
                      generator + ' | append [search index=bad]', 'spl1 "\\u0000index=bad"'):
            self.assertEqual(inspect(wrapper, other), ("partial", [("lookups", "ops.csv")], "spl2"))
        self.assertEqual(inspect('spl1 "' + 'x' * 32768 + '"'), ("limited", [], "limit"))

    def test_inline_studio_and_classic_bounds_are_structural(self):
        charts = [{"title": "index=fiction", "search": "search index=real"},
                  {"search": '| savedsearch "Orders"', "options": {"search": "index=fiction"}}]
        doc = {"type": "studio", "visualizations": charts}
        def check():
            return project_detail("views", {"xml": json.dumps(doc)})
        self.assertEqual(check(), ("inspected", [("index", "real"), ("saved_searches", "Orders")], None))
        charts.append({"search": "index=unexpected"})
        self.assertEqual(check()[::2], ("partial", "query"))
        doc.pop("type")
        self.assertEqual(check(), ("partial", [], "missing_sources"))
        classic = "<form><searchString>index=ok<earliest>-1h</earliest><latest>now</latest></searchString></form>"
        self.assertEqual(project("views", {"xml": classic}), ("inspected", [("index", "ok")]))
        for invalid in (classic.replace("</latest>", "</latest> index=bad"), classic.replace("latest", "other")):
            self.assertEqual(project("views", {"xml": invalid}), ("partial", []))
        for xml, reason in [("<view/>", "view_shell"), ("<dashboard/>", "no_search"),
                            ("<custom/>", "custom_view"), ("<query/>", "query"),
                            ('{"dataSources":{"s":{"type":"ds.spl2"}}}', "spl2")]:
            self.assertEqual(project_detail("views", {"xml": xml})[2], reason)

    def test_invalid_or_oversize_never_complete(self):
        for xml in ["<query>index=no", '<!DOCTYPE x><query>index=no</query>', '<view/>',
                    '<dashboard><panel ref="other"/></dashboard>', '<dashboard><label>index=no</label></dashboard>']:
            state, refs = project("views", {"xml": xml})
            self.assertNotEqual(state, "inspected")
            self.assertFalse(refs)
        for xml in ['<query>index=no</query>' + ' ' * MAX_VIEW, '<query>' + 'x' * 33000 + '</query>']:
            self.assertEqual(project("views", {"xml": xml}), ("limited", []))

    def test_larger_views_still_bound_each_dimension(self):
        self.assertEqual(project("views", {"xml": "<view><label>index=secret</label></view>"}), ("unavailable", []))
        view = "<form><label>" + "z"*90000 + "</label><searchPostProcess>search index=orders</searchPostProcess></form>"
        self.assertEqual(project("views", {"xml": view}), ("inspected", [("index", "orders")]))
        doc = {"dataSources":{"s":{"type":"ds.search", "options":{"query":"index=orders"}}}, "label":"a"*70000}
        self.assertEqual(project("views", {"xml": json.dumps(doc)}), ("inspected", [("index", "orders")]))
        for body in ["é"*(MAX_VIEW//2), "<html/>"*8192, "<query>index=a</query>"*513,
                     ("<query>index=a " + " "*30000 + "</query>")*9]:
            self.assertEqual(project("views", {"xml": "<form>" + body + "</form>"})[0], "limited")

    def test_data_model_fields_and_macro_resolution(self):
        model = {"objects": [{"constraints": [{"search": "index=logs"}], "baseSearch": "index=extra",
                              "description": "index=unrelated"}]}
        self.assertEqual(project("data_models", {"description": json.dumps(model)})[1],
                         [("index", "extra"), ("index", "logs")])
        items = [ko("macros", "helper", definition="index=billing", app="pay"),
                 ko("views", app="pay", xml="<form><search><query>`helper`</query></search></form>")]
        self.assertEqual(relationships(capture(items))[0][1]["via"], {"billing": "helper"})
        self.assertFalse(relationships(capture(items + [items[0]]))[0][1]["via"])

    def test_only_exact_macro_arity_can_resolve(self):
        items = [ko("macros", "m(1)", app="pay", definition="index=single"),
                 ko("macros", "m(2)", app="pay", definition="index=double"),
                 ko("saved_searches", app="pay", search="`m(arg)`"),
                 ko("saved_searches", app="pay", search="`m(arg, x)`"),
                 ko("saved_searches", app="pay", search='`m("arg, x")`'),
                 ko("saved_searches", app="pay", search="`m`")]
        rows, _ = relationships(capture(items))
        self.assertEqual([i["via"] for i in rows[2:]], [{"single":"m(1)"}, {"double":"m(2)"}, {}, {}])
        self.assertTrue(rows[4]["gaps"])
        self.assertTrue(rows[5]["gaps"])


class PageTests(unittest.IsolatedAsyncioTestCase):
    async def test_mcp_alert_alias_never_implies_a_running_alert(self):
        engine = DiscoveryEngine("https://lab.test/mcp", "test", None, verify_ssl=True)
        for flags in ({"disabled": "0"}, {"enabled": "1"}, {}, {"disabled": "1"}, {"enabled": "0"}):
            item = {"name": "ops", "alert_type": "always", "actions": "", "cron_schedule": "* * * * *", **flags}
            result = await engine._analyze_knowledge_object_findings(item, "alerts")
            disabled = flags in ({"disabled": "1"}, {"enabled": "0"})
            self.assertEqual(result, ["MCP alert listing · 'ops' · " + (
                "Saved search disabled" if disabled else "Alert activity unverified")])

    async def test_view_details_fallback_is_verified_and_restarts_paging(self):
        fields = ["schema_version", "offset", "kind"]
        schema = {"required": fields, "properties": dict.fromkeys(fields, {"type": "string"})}
        engine = DiscoveryEngine("https://lab.test/mcp", "test", None, verify_ssl=True,
                                 available_tools=[TOOL, "splunk_get_user_info"], tool_schemas={TOOL: schema})
        first = dict(page(101), kind="view_details", results=[dict(x, reason=None) for x in page(101)["results"]])
        for fallback in (page(), dict(page(), principal="other")):
            engine._cached_mcp_call = AsyncMock(side_effect=[ValueError(), first, ValueError(), fallback])
            result = await collect(engine, kinds=("views",), principal="alex", detailed_views=True)
            self.assertEqual([x.args[1]["offset"] for x in engine._cached_mcp_call.await_args_list], ["0", "0", "100", "0"])
            self.assertEqual(len(result["views"].get("objects", [])), int(fallback["principal"] == "alex"))

    async def test_caller_bindings_require_verified_scoped_parent_and_exact_name(self):
        parent = dict(row(2), app="other", name="Orders")
        async def fetch(kind, item, scope="a"*64):
            payload = dict(page(), kind=kind, results=[item])
            return await _read_kind(AsyncMock(return_value=payload), lambda: False, "alex", kind, scope)
        saved = await fetch("saved_searches", parent)
        async def snapshot(bindings, scope="a"*64):
            item = dict(row(), refs=[["saved_searches", "Orders"]], reason=None, bindings=bindings)
            views = await fetch("view_bindings", item, scope)
            return capture([], dependencies={"views": views, "saved_searches": saved})

        linked = await snapshot({"Orders": parent["key"]})
        result = relationships(linked)[0][0]
        self.assertEqual(result["via"], {"orders": "Orders (other)"})
        self.assertFalse(result["gaps"])
        self.assertNotIn(parent["key"], json.dumps(linked))
        for invalid in ({}, {"Orders": "bogus"}, {"Orders": None}, {"Extra": parent["key"]}):
            with self.assertRaises(ValueError):
                await snapshot(invalid)
        for key in ("not_visible", "unverified", "ambiguous", "b"*64):
            test = relationships(await snapshot({"Orders": key}))[0][0]
            self.assertFalse(test["via"])
            self.assertTrue(test["gaps"])
        cross = await snapshot({"Orders": parent["key"]}, "b"*64)
        self.assertFalse(relationships(cross)[0][0]["via"])
        old = await snapshot({"Orders": parent["key"]})
        del old["objects"][0]["bindings"]
        self.assertEqual(compare_graphs(old, linked)["counts"]["coverage"], 1)

    async def test_detailed_views_validate_reason_and_separate_coverage_changes(self):
        item = dict(row(), reason="view_shell", state="unavailable", refs=[])
        async def read(obj, kind="view_details"):
            payload = dict(page(), kind=kind, results=[obj])
            return await _read_kind(AsyncMock(return_value=payload), lambda: False, "alex", kind, "b"*64)
        for bad in (dict(item, reason="private"), dict(item, state="inspected"), dict(item, reason=None),
                    dict(item, reason="spl2"), dict(item, search="private")):
            with self.assertRaises(ValueError):
                await read(bad)
        before = capture([], dependencies={"views": await read(dict(row(), state="unavailable", refs=[]), "views")})
        after = capture([], dependencies={"views": await read(item)})
        self.assertEqual(compare_graphs(before, after)["counts"], {"coverage": 1})
        self.assertEqual(compare_graphs(after, after)["counts"], {"same": 1})
        self.assertEqual(inventory_coverage(after)[0]["views"]["reasons"], {"View shell without a static search": 1})
        counts, warnings = inventory_coverage(after)
        self.assertEqual(view_breakdown(counts["views"]), {
            "listed": 1, "inspected": 0, "view_shell": 1, "no_search": 0, "unresolved": 0})
        self.assertTrue(any("no static search" in note for note in warnings))
        self.assertFalse(any("could not be inspected" in note for note in warnings))
        self.assertEqual(view_breakdown(inventory_coverage(before)[0]["views"])["unresolved"], 1)
        after["sources"]["views"]["status"] = "inconsistent"
        self.assertEqual(view_breakdown(inventory_coverage(after)[0]["views"])["unresolved"], 1)
        self.assertEqual(relationships(after)[0][0]["gaps"], ["View shell without a static search"])

    async def test_alerts_require_unique_exact_search_and_complete_lists(self):
        async def graph(alert, native=None, complete=True, saved=True):
            searches = native or [row()]
            payload = dict(page(), kind="saved_searches", results=searches, total=len(searches))
            data = await _read_kind(AsyncMock(return_value=payload), lambda: False, "alex", "saved_searches", "b"*64)
            standard = [ko("saved_searches", "view1", app="pay", search="index=orders", disabled=False)] * len(searches)
            return capture([*standard, alert], dependencies={"saved_searches": data},
                           saved_complete=saved, alerts_complete=complete)

        for app in ({}, {"app": "pay"}):
            alert = ko("alerts", "view1", search="index=orders", **app)
            valid = await graph(alert)
            self.assertEqual(compare_graphs(valid, valid)["counts"], {"same": 2})
            self.assertEqual(len({o["object_id"] for o in valid["objects"]}), 2)
            self.assertNotIn("index=orders", json.dumps(valid))
            for bad in (await graph(alert, complete=False), await graph(alert, saved=False),
                        await graph(alert, [row(), dict(row(2), name="view1")]),
                        await graph(alert, [dict(row(), disabled=True)]),
                        await graph(ko("alerts", "view1", app="other", search="index=orders")),
                        await graph(ko("alerts", "view1", search="index=orders | stats count"))):
                self.assertNotIn("alerts", bad["sources"])
                self.assertFalse(any("object_id" in o for o in bad["objects"] if o["kind"] == "alerts"))

    async def test_splunk_gateway_counts_one_rest_response_per_page(self):
        engine = DiscoveryEngine("https://example.test/mcp", "fixture", None, verify_ssl=True)
        def wrapped(payload, **metadata):
            envelope = {"results":[payload], "truncated":False, "total_rows":1, **metadata}
            return engine._parse_tool_response({"result":{"structuredContent":envelope}})
        pages = [wrapped(page(101)), wrapped(page(101, 100))]
        result = await _read_kind(AsyncMock(side_effect=pages), lambda:False, "alex", "views")
        self.assertEqual(len(result["objects"]), 101)
        for metadata in ({"truncated": True}, {"truncated": 0}, {"total_rows": 0}, {"total_rows": True},
                         {"total_rows": 101}, {"warnings": ["partial"]}, {"principal": "blair"}):
            with self.subTest(metadata=metadata), self.assertRaises(ValueError):
                await _read_kind(AsyncMock(return_value=wrapped(page(), **metadata)), lambda:False, "alex", "views")

    async def test_engine_gateway_envelopes_and_caller_checks(self):
        fields = ["schema_version", "offset", "kind"]
        schema = {"required":fields,"properties":dict.fromkeys(fields,{"type":"string"})}
        engine = DiscoveryEngine("https://example.test/mcp", "fixture", None, verify_ssl=True,
                                 available_tools=[TOOL, "splunk_get_user_info"], tool_schemas={TOOL:schema})
        engine.environment_overview = SimpleNamespace(authenticated_user="alex")
        async def gateway(name, args):
            payload = dict(page(), kind=args["kind"])
            envelope = {"views":{"results":[payload]}, "macros":payload,
                        "data_models":{"status_code":200,"content":json.dumps(payload)}}[args["kind"]]
            return engine._parse_tool_response({"result":{"content":[{"type":"text", "text":json.dumps(envelope)}]}})
        engine._cached_mcp_call = AsyncMock(side_effect=gateway)
        result = await collect(engine)
        self.assertEqual(engine._cached_mcp_call.await_count, 3)
        for key in ("views", "macros", "data_models"):
            self.assertEqual(result[key]["objects"][0]["kind"], key)
        self.assertEqual(len({page["objects"][0]["object_id"] for page in result.values()}), 3)
        self.assertNotIn(row()["key"], json.dumps(result))
        self.assertNotIn("alex", json.dumps(result))
        graph = capture([], dependencies=result)
        self.assertNotIn("object_id", json.dumps(inspect_report({"object_dependencies":graph})))
        self.assertNotIn("identity_scope", json.dumps(inspect_report({"object_dependencies":graph})))
        for bad in [{"required":[{}]}, {"properties":[]}, {"properties":dict.fromkeys(fields,{"type":"integer"})}]:
            engine._tool_schemas[TOOL] = dict(schema, **bad)
            self.assertEqual((await collect(engine))["views"]["status"], "unverified")
        engine._tool_schemas[TOOL] = schema
        engine.verify_ssl = False
        self.assertEqual((await collect(engine))["views"]["status"], "unverified")
        engine.verify_ssl = True
        engine.environment_overview.authenticated_user = ""
        self.assertEqual((await collect(engine))["views"]["status"], "unverified")
        self.assertEqual(engine._cached_mcp_call.await_count, 3)
        engine.verify_ssl = True
        engine.environment_overview.authenticated_user = "alex"
        engine.mcp_url = "https://other.test/mcp"
        other = await collect(engine)
        self.assertNotEqual(other["views"]["objects"][0]["object_id"], result["views"]["objects"][0]["object_id"])

    async def test_partial_or_conflicting_wrapper_is_rejected(self):
        for value in [dict(page(), truncated=True), dict(page(), warnings=["partial"]),
                      {"results":[page()], "principal":"blair"}, {"status_code":206, "content":page()},
                      {"results":[page()], "unparsed_parts":1}]:
            with self.assertRaises(ValueError):
                await _read_kind(AsyncMock(return_value=value), lambda:False, "alex", "views")

    async def test_complete_projection_only(self):
        call = AsyncMock(side_effect=[page(101), page(101, 100)])
        data = await _read_kind(call, lambda: False, "alex", "views")
        self.assertEqual(len(data["objects"]), 101)
        self.assertNotIn("key", data["objects"][0])
        self.assertEqual(call.await_args.args[1], {"schema_version": "1", "offset": "100", "kind": "views"})
        manifest = {"views": data}
        graph = capture([ko("views", "view1")], dependencies=manifest)
        self.assertEqual(inventory_coverage(graph)[0]["views"], {"listed":101, "scoped":101, "inspected":101, "standard":1})
        self.assertNotIn("alex", json.dumps(graph))
        partial = dict(page(), results=[dict(row(), state="partial")])
        one = await _read_kind(AsyncMock(return_value=partial), lambda:False, "alex", "views")
        fallback = capture([ko("views","view1",xml="<query>index=old</query>")], dependencies={"views":one})
        self.assertEqual(fallback["sources"]["views"]["status"], "inconsistent")
        incomplete = capture([ko("views","view1")], dependencies={"views":one})
        self.assertEqual(inventory_coverage(incomplete)[0]["views"]["incomplete"], {"partial":1})
        for original in [ko("views", "absent"), ko("views", "view1", app="another")]:
            graph = capture([original], dependencies=manifest)
            self.assertEqual(graph["sources"]["views"]["status"], "inconsistent")
            self.assertEqual(len(graph["objects"]), 1)
            self.assertIn("standard inventory", str(inspect_report({"object_dependencies": graph})["warnings"]))

    async def test_mismatched_identity_kind_and_page_are_discarded(self):
        for updates in ({"offset": 0}, {"principal": "blair"}, {"total": 102}, {"schema_version": "2"},
                        {"kind": "macros"}, {"results": []}, {"results": [row(1)]},
                        {"results": [dict(row(101), search="secret")]}, {"results": [dict(row(101), refs=[["index", "a | b"]])]}):
            with self.subTest(keys=list(updates)), self.assertRaises(ValueError):
                await _read_kind(AsyncMock(side_effect=[page(101),dict(page(101,100),**updates)]),
                                 lambda:False,"alex","views")

    async def test_missing_tool_or_incomplete_contract(self):
        e = SimpleNamespace(_available_tools=set(), _cached_mcp_call=AsyncMock())
        self.assertEqual(await collect(e), {})
        e._available_tools.update([TOOL,"splunk_get_user_info"])
        e.environment_overview = SimpleNamespace(authenticated_user="alex")
        e._schema_for = Mock(return_value={})
        self.assertEqual((await collect(e))["views"]["status"], "unverified")
        e._cached_mcp_call.assert_not_awaited()

    async def test_limits_fail_closed_and_do_not_leak_transport_errors(self):
        call = AsyncMock(return_value=page(1001))
        self.assertEqual(await _read_kind(call, lambda: False, "alex", "views"), {"status":"limited"})
        self.assertEqual(await _read_kind(call, lambda: True, "alex", "views"), {"status":"limited"})
        self.assertEqual(call.await_count, 1)
        fields = ["schema_version", "offset", "kind"]
        e = SimpleNamespace(_available_tools={TOOL, "splunk_get_user_info"}, verify_ssl=True, mcp_url="https://lab.test",
                            environment_overview=SimpleNamespace(authenticated_user="alex"),
                            _schema_for=lambda _: {"required":fields,"properties":dict.fromkeys(fields,{"type":"string"})},
                            _cached_mcp_call=AsyncMock(side_effect=ValueError("private error")), _deadline_exceeded=lambda:False)
        result = await collect(e)
        self.assertTrue(all(i=={"status":"unavailable"} for i in result.values()))
        self.assertNotIn("private error",json.dumps(result))
