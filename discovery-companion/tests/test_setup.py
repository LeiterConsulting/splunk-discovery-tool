import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
from unittest import TestCase
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import discovery_submit
import package_lab
import setup_companion as setup


class CompanionSetupTests(TestCase):
    def test_package_is_reproducible_and_excludes_local_files_and_certificates(self):
        with tempfile.TemporaryDirectory() as output:
            with patch.object(sys, "argv", ["package_lab", output]), patch("sys.stdout", io.StringIO()):
                package_lab.main()
                path = next(Path(output).glob("*.tgz"))
                first = path.read_bytes()
                package_lab.main()
                self.assertEqual(path.read_bytes(), first)
            with tarfile.open(path) as archive:
                notice = archive.extractfile(package_lab.APP + "/LICENSE").read()
                self.assertEqual(notice.decode(), (package_lab.ROOT.parent / "LICENSE").read_text(encoding="utf-8"))
                self.assertTrue(all(i.isfile() and i.uid == i.gid == 0 and i.mtime == 0 for i in archive))
                self.assertFalse(any("/local/" in name or ".pem" in name for name in archive.getnames()))
                conf = archive.extractfile(package_lab.APP + "/default/discovery_companion_lab.conf").read()
                self.assertIn(b"mode = off", conf)
                self.assertIn(b"[dependencies]\nallowed_users =\n", conf)
                self.assertIn(b"[evidence]\nallowed_users =\n", conf)
                self.assertIn(package_lab.APP + "/bin/discovery_evidence_catalog.py", archive.getnames())
                manifest = archive.extractfile(package_lab.APP + "/default/app.conf").read()
                self.assertNotIn(b"is_configured", manifest)
                self.assertIn(b"[id]\nname = discovery_companion_lab\nversion = " + setup.VERSION.encode(), manifest)
                acl = archive.extractfile(package_lab.APP + "/metadata/default.meta").read()
                self.assertIn(b"[]\naccess = read : [ * ], write : [ admin ]", acl)
                self.assertIn(b"[discovery_companion_lab]\naccess = read : [ admin ], write : [ admin ]", acl)
                self.assertEqual(archive.extractfile(package_lab.APP + "/bin/discovery_dependencies.py").read(),
                                 package_lab.RULES.read_text(encoding="utf-8").encode("utf-8"))
            payload = json.loads(next(Path(output).glob("*-registration.json")).read_text())
            self.assertEqual(len(payload["tools"]), 5)
            projection = json.loads(next(Path(output).glob("*-dependencies.json")).read_text())["tools"]
            self.assertEqual(len(projection), 1)
            endpoint = projection[0]["_meta"]["execution"]
            self.assertEqual(endpoint["method"], "GET")
            self.assertEqual(endpoint["endpoint"], "/services/discovery_companion_lab/v1/dependencies")
            self.assertEqual(set(endpoint["params"]), {"output_mode", "schema_version", "kind", "offset"})
            checked = json.loads(next(Path(output).glob("*-evidence.json")).read_text())["tools"]
            self.assertEqual(checked, [package_lab.evidence_definition()])
            self.assertEqual(checked[0]["_meta"]["execution"]["method"], "POST")
            self.assertNotIn("query", checked[0]["inputSchema"]["properties"])

    def test_checkout_line_endings_do_not_change_package_or_registration_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "app"
            (source / "default").mkdir(parents=True)
            rules = Path(temp) / package_lab.RULES.name
            outputs = []
            for system, newline in (("unix", "\n"), ("windows", "\r\n")):
                for name in ("tools.conf", "restmap.conf", "discovery_companion_lab.conf"):
                    text = (package_lab.SOURCE / "default" / name).read_text(encoding="utf-8")
                    (source / "default" / name).write_text(text, encoding="utf-8", newline=newline)
                rules.write_text("def example():\n    return True\n", encoding="utf-8", newline=newline)
                output = Path(temp) / system
                with patch.object(package_lab, "SOURCE", source), patch.object(package_lab, "RULES", rules), \
                        patch.object(sys, "argv", ["package_lab", str(output)]), patch("sys.stdout", io.StringIO()):
                    package_lab.main()
                files = {p.name: p.read_bytes() for p in output.iterdir()}
                self.assertEqual(len(files), 5)
                for name, data in files.items():
                    if not name.endswith(".tgz"):
                        self.assertNotIn(b"\r", data)
                outputs.append(files)
            self.assertEqual(outputs[0], outputs[1])

    def test_local_transport_requires_identity_and_connects_only_to_loopback(self):
        self.assertEqual(discovery_submit.transport_state(), "unverified")
        with patch("discovery_submit.transport_settings", return_value=("server.example", 9089, "")), \
                patch("discovery_submit.socket.create_connection") as connect, \
                patch("discovery_submit.ssl.create_default_context") as context:
            self.assertEqual(discovery_submit.transport_state(), "verified")
            connect.assert_called_once_with(("127.0.0.1", 9089), 3)
            context.return_value.wrap_socket.assert_called_once_with(connect.return_value, server_hostname="server.example")
            context.return_value.wrap_socket.side_effect = OSError()
            self.assertEqual(discovery_submit.transport_state(), "unverified")

    def test_setup_never_overwrites_conflicting_tools(self):
        spec = next(package_lab.definitions())
        spec["tool_id"] = f"{setup.APP}:{spec['name']}"
        spec["_meta"]["execution"]["endpoint"] = "/different"
        with patch.object(setup, "read", side_effect=[{"tools": [spec]}, {"enabled_tools": []}]):
            with self.assertRaisesRegex(ValueError, "conflicting"):
                setup.check_catalog(None)

    def test_register_only_missing_and_preserve_existing_enabled(self):
        specs = list(package_lab.definitions())
        for spec in specs:
            spec["tool_id"] = f"{setup.APP}:{spec['name']}"
        specs[0]["inputSchema"].pop("required")
        status = {"handler_build": 11, "app": {"version": setup.VERSION, "build": 11}, "pilot": {"mode": "off"}}
        client = Mock()
        enabled = {"enabled_tools": specs[:1]}
        reads = [status, {"tools": specs[:-1]}, enabled, {"tools": specs}, enabled, status]
        with patch.object(setup, "read", side_effect=reads):
            self.assertEqual(setup.setup(client, "register", None, None, None), status)
        client.post.assert_called_once_with(setup.CATALOG, json=list(package_lab.definitions())[-1])

    def test_empty_provider_setting_on_102_only_and_index_restrictions_still_apply(self):
        from discovery_access import IndexAccess
        native = Mock()
        access = IndexAccess(native, ["reader"], ["main"])
        policy = {"srchFederatedProvidersAllowed": [], "srchIndexesAllowed": ["main"]}
        access.policies = Mock(return_value={"reader": policy})
        server = {"version": "10.2.8"}
        native.request.side_effect = lambda path: {"entry": [
            {"name": "main", "content": server if path.endswith("/info") else {"datatype": "event", "disabled": False}}
        ]}
        self.assertEqual(access.resolve(["main"])[0], ["main"])
        for version in ("10.4.4", "10.20.0", "unknown"):
            server["version"] = version
            self.assertEqual(access.resolve(["main"])[0], [])
        server["version"] = "10.2.8"
        for field, value in (("srchIndexesDisallowed", ["main"]), ("srchFederatedProvidersDisallowed", ["local"]),
                             ("srchFederatedProvidersAllowed", ["another"]), ("srchIndexesAllowed", [])):
            with patch.dict(policy, {field: value}):
                self.assertEqual(access.resolve(["main"])[0], [])
        del policy["srchFederatedProvidersAllowed"]
        self.assertEqual(access.resolve(["main"])[0], [])
