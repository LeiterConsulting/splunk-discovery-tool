"""Fixed-scope projection must use caller ACLs and never transport native definitions."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch
from types import ModuleType
from configparser import ConfigParser

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from discovery_lab import LabError
from discovery_objects import dependency_page


class DependencyTests(unittest.TestCase):
    def setUp(self):
        self.args = {"kind": "views", "offset": "0", "schema_version": "1"}
        self.user = {"entry": [{"content": {"username": "alex", "capabilities": ["search"]}}]}
        self.obj = {
            "name": "view1", "acl": {"owner": "private-owner", "app": "ops"},
            "content": {"eai:data": "<dashboard><search><query>index=ops | stats count</query></search></dashboard>",
                        "description": "secret description", "author": "private-owner"},
        }
        self.page = {"paging": {"total": 1, "offset": 0}, "entry": [self.obj]}

    def test_all_index_types_use_global_path_and_project_only_event_totals(self):
        for datatype in ("event", "metric", None):
            self.obj["content"].update(datatype=datatype, disabled=False, totalEventCount=45)
            get = Mock(side_effect=[self.user, self.page])
            item = dependency_page(get, "alex", {"alex"}, dict(self.args, kind="indexes"))["results"][0]
            get.assert_called_with("/services/data/indexes", count="100", offset="0",
                                   sort_key="name", sort_dir="asc", datatype="all")
            self.assertEqual(item, {"name": "view1", "datatype": datatype or "unknown", "disabled": False,
                                    "totalEventCount": 45 if datatype == "event" else None})
        self.obj["content"].pop("disabled")
        with self.assertRaises(LabError):
            dependency_page(Mock(side_effect=[self.user, self.page]), "alex", {"alex"}, dict(self.args, kind="indexes"))

    def test_lookup_file_app_comes_from_native_acl_and_keeps_duplicates(self):
        self.obj["content"]["app"] = "eai:appName"
        self.page["entry"].append(dict(self.obj, acl={"app": "other", "owner": "private-owner"}))
        self.page["paging"]["total"] = 2
        get = Mock(side_effect=[self.user, self.page])
        rows = dependency_page(get, "alex", {"alex"}, dict(self.args, kind="lookup_files"))["results"]
        get.assert_called_with("/servicesNS/-/-/data/lookup-table-files", count="100", offset="0",
                               sort_key="name", sort_dir="asc")
        self.assertEqual([r["app"] for r in rows], ["ops", "other"])
        self.assertEqual(len({r["key"] for r in rows}), 2)
        self.assertTrue(all(set(r) == {"key", "app", "name"} for r in rows))
        self.assertNotIn("private-owner", json.dumps(rows))

    def test_large_form_and_shell_do_not_forward_source(self):
        for xml, state, refs in [
            ("<form><label>" + "z"*90000 + "</label><search><query>index=ops | stats count</query></search></form>",
             "inspected", [("index", "ops")]),
            ("<view><label>index=ops</label></view>", "unavailable", []),
            ("<view><module name='custom'/></view>", "partial", []),
        ]:
            self.obj["content"]["eai:data"] = xml
            get = Mock(side_effect=[self.user, self.page])
            result = dependency_page(get, "alex", {"alex"}, self.args)["results"][0]
            self.assertEqual((result["state"], result["refs"]), (state, refs))
            self.assertNotIn("stats count", json.dumps(result))

    def test_effective_view_namespace_is_bounded_and_caller_only(self):
        self.obj["content"]["eai:data"] = '<form><search ref="Orders"/><search ref="Hidden"/></form>'
        saved = {"name": "Orders", "acl": {"owner": "private-owner", "sharing": "global", "app": "other"}}

        def check(rows, total=None):
            page = {"entry": rows, "paging": {"offset": 0, "total": len(rows) if total is None else total}}
            get = Mock(side_effect=[self.user, self.page, page])
            result = dependency_page(get, "alex", {"alex"}, dict(self.args, kind="view_bindings"))
            self.assertNotIn("private-owner", json.dumps(result))
            self.assertEqual(get.call_count, 3)
            get.assert_called_with("/servicesNS/alex/ops/saved/searches", count="1000", offset="0",
                                   sort_key="name", sort_dir="asc", f="disabled")
            return result["results"][0]["bindings"]

        binding = check([saved])
        self.assertRegex(binding["Orders"], "^[0-9a-f]{64}$")
        self.assertEqual(binding["Hidden"], "not_visible")
        self.assertEqual(check([saved, saved])["Orders"], "ambiguous")
        self.assertEqual(check([], 1)["Hidden"], "unverified")
        saved["acl"]["sharing"] = "app"
        self.assertEqual(check([saved])["Orders"], "unverified")
        self.obj["acl"]["app"] = "../ops"
        get = Mock(side_effect=[self.user, self.page])
        result = dependency_page(get, "alex", {"alex"}, dict(self.args, kind="view_bindings"))
        self.assertEqual(get.call_count, 2)
        self.assertEqual(result["results"][0]["bindings"]["Orders"], "unverified")

    def test_no_system_reads_or_raw_data(self):
        get = Mock(side_effect=[self.user, self.page])
        answer = dependency_page(get, "alex", {"alex"}, self.args)
        self.assertEqual(get.call_count, 2)
        get.assert_called_with("/servicesNS/-/-/data/ui/views", count="100", offset="0", sort_key="name", sort_dir="asc")
        self.assertEqual(answer["results"][0]["refs"], [("index", "ops")])
        self.assertEqual(answer["results"][0]["app"], "ops")
        for text in ("private-owner", "stats count", "secret description", "<dashboard>", "eai:data"):
            self.assertNotIn(text, json.dumps(answer))

    def test_shared_panels_use_exact_app_and_complete_unique_native_page(self):
        self.obj["content"]["eai:data"] = '<form><panel ref="p" app="ops"/><panel ref="p"/></form>'
        panel = {"name": "p", "acl": {"app": "ops"},
                 "content": {"eai:data": "<panel><search><query>index=lab | stats count</query></search></panel>"}}
        def project(*rows, **patches):
            reply = {"paging": {"total": len(rows), "offset": 0}, "entry": rows, **patches}
            get = Mock(side_effect=[self.user, self.page, reply])
            result = dependency_page(get, "alex", {"alex"}, dict(self.args, kind="view_details"))
            get.assert_called_with("/servicesNS/-/-/data/ui/panels", count="100", offset="0",
                                   sort_key="name", sort_dir="asc")
            self.assertEqual(get.call_count, 3)
            self.assertNotIn("stats count", json.dumps(result))
            return result["results"][0]

        self.assertEqual(project(panel)["refs"], [("index", "lab")])
        for result in (project(panel, panel), project(dict(panel, acl={"app": "other"})),
                       project(panel, messages=["error"]), project(panel, paging={"total": 2, "offset": 0}),
                       project(dict(panel, content={"eai:data": '<panel><panel ref="p"/></panel>'}))):
            self.assertEqual((result["state"], result["reason"], result["refs"]), ("partial", "shared_panel", []))
        self.obj["content"]["eai:data"] = '<form><panel ref="p" app="other"/></form>'
        get = Mock(side_effect=[self.user, self.page])
        result = dependency_page(get, "alex", {"alex"}, dict(self.args, kind="view_details"))
        self.assertEqual(result["results"][0]["reason"], "shared_panel")
        self.assertEqual(get.call_count, 2)

    def test_fixed_saved_search_projection_drops_source_and_enforces_owner(self):
        self.obj["content"].update(search="index=ops | stats count", qualifiedSearch="index=hidden")
        get = Mock(side_effect=[self.user, self.page])
        args = dict(self.args, kind="saved_searches")
        item = dependency_page(get, "alex", {"alex"}, args)["results"][0]
        get.assert_called_with("/servicesNS/-/-/saved/searches", count="100", offset="0",
                               sort_key="name", sort_dir="asc")
        self.assertEqual(item["refs"], [("index", "ops")])
        self.assertNotIn("private-owner", json.dumps(item))
        self.assertNotIn("stats count", json.dumps(item))
        self.obj["acl"]["owner"] = ""
        with self.assertRaises(LabError):
            dependency_page(Mock(side_effect=[self.user, self.page]), "alex", {"alex"}, args)

    def test_alert_flags_project_the_complete_collection_without_condition_text(self):
        data = self.obj["content"]
        data.update({"alert.track": False, "alert_type": "always", "alert_threshold": "",
                     "alert_condition": "private predicate", "actions": "private action",
                     "is_scheduled": True, "disabled": True, "search": "index=orders | stats count"})

        def read(kind="saved_search_details"):
            get = Mock(side_effect=[self.user, self.page])
            item = dependency_page(get, "alex", {"alex"}, dict(self.args, kind=kind))["results"][0]
            get.assert_called_with("/servicesNS/-/-/saved/searches", count="100", offset="0",
                                   sort_key="name", sort_dir="asc")
            self.assertNotIn("private", json.dumps(item))
            return item

        ordinary = read()
        self.assertEqual(ordinary["alert_flags"], {"tracked": False, "condition": False,
                                                  "threshold": False, "scheduled": True})
        self.assertTrue(ordinary["disabled"])
        ordinary.pop("alert_flags")
        self.assertEqual(ordinary, read("saved_searches"))
        for field, value, signal in [("alert_threshold", 0, "threshold"), ("alert_threshold", "0", "threshold"),
                                     ("alert.track", "1", "tracked"), ("alert_type", "custom", "condition")]:
            with patch.dict(data, {field: value}):
                self.assertTrue(read()["alert_flags"][signal])
        for field in ("alert_type", "alert.track", "alert_threshold", "is_scheduled", "disabled"):
            with patch.dict(data), self.assertRaises(LabError):
                del data[field]
                read()
        for field, value in [("alert.track", "auto"), ("is_scheduled", "unknown"), ("alert_type", ""),
                             ("alert_threshold", False), ("alert_threshold", [])]:
            with patch.dict(data, {field: value}), self.assertRaises(LabError):
                read()

    def test_unsupported_inputs_or_disabled_users_make_no_reads(self):
        get = Mock()
        for allowed, args in [([], {}), (["*"], {}), (["alex"], {"kind": "saved/searches"}),
                              (["alex"], {"kind": "other"}), (["alex"], {"offset": "1"}),
                              (["alex"], {"offset": "-100"}), (["alex"], {"offset": "1000"})]:
            with self.subTest(args=args), self.assertRaises(LabError):
                dependency_page(get, "alex", allowed, {**self.args, **args})
        get.assert_not_called()

    def test_wrong_identity_or_capability_does_not_open_inventory(self):
        for update in [{"username":"someone"}, {"capabilities":[]}]:
            self.user["entry"][0]["content"].update(update)
            get = Mock(return_value=self.user)
            with self.assertRaises(LabError):
                dependency_page(get, "alex", {"alex"}, self.args)
            get.assert_called_once_with("/services/authentication/current-context")

    def test_short_page_or_native_warning_cannot_count_as_success(self):
        for patch in [{"entry":[]}, {"paging":{"total":1,"offset":100}}, {"messages":[{"type":"WARN"}]}]:
            get = Mock(side_effect=[self.user, {**self.page, **patch}])
            with self.assertRaises(LabError):
                dependency_page(get, "alex", {"alex"}, self.args)

    def test_duplicates_keep_distinct_ids(self):
        self.page["entry"].append(dict(self.obj, acl={"app":"ops", "owner":"other"}))
        self.page["paging"]["total"] = 2
        answer = dependency_page(Mock(side_effect=[self.user, self.page]), "alex", {"alex"}, self.args)
        self.assertEqual(len({r["key"] for r in answer["results"]}), 2)

    def test_handler_get_only_with_exact_caller_and_explicit_policy(self):
        fake = {name: ModuleType(name) for name in (
            "splunk", "splunk.rest", "splunk.persistconn", "splunk.persistconn.application")}
        fake["splunk.persistconn.application"].PersistentServerConnectionApplication = type("Persistent", (), {})
        fake["splunk"].rest = fake["splunk.rest"]
        read = fake["splunk.rest"].simpleRequest = Mock(
            side_effect=[(None, json.dumps(value)) for value in (self.user, self.page)])
        config = ConfigParser()
        config["dependencies"] = {"allowed_users":"*"}
        config["pilot"] = {"allowed_users":"alex", "mode":"run"}
        request = {"query":list(self.args.items()), "method":"GET",
                   "session":{"user":"alex", "authtoken":"caller-session"}, "system_authtoken":"unused"}
        with patch.dict(sys.modules, fake), patch("discovery_objects_handler.configuration", return_value=config):
            from discovery_objects_handler import ObjectHandler
            handler = ObjectHandler()
            def send(**kwargs):
                return handler.handle(json.dumps({**request, **kwargs}))
            self.assertEqual(send()["status"], 403)
            config["dependencies"]["allowed_users"] = "alex"
            self.assertEqual(send(method="POST")["status"], 405)
            self.assertEqual(send(session={"user":"alex"})["status"], 403)
            self.assertEqual(send(query=request["query"] + [["extra","path"]])["status"], 400)
            self.assertEqual(send(query=request["query"] + [["offset","0"]])["status"], 400)
            self.assertEqual(send(query=list(dict(self.args,schema_version="2").items()))["status"], 400)
            read.assert_not_called()
            response = send()
            self.assertEqual(response["status"], 200)
            self.assertEqual(response["headers"]["Cache-Control"], "no-store")
            self.assertEqual(read.call_count, 2)
            for call in read.call_args_list:
                self.assertEqual(call.kwargs["sessionKey"], "caller-session")
                self.assertEqual(call.kwargs["method"], "GET")
            self.assertNotIn("caller-session", json.dumps(response))
