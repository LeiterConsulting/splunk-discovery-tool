"""Report list provenance is explicit, scoped and tied to an unchanged file."""

import asyncio
import json
import os
import sys
import tempfile
import unittest
from contextlib import chdir
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import web_app
from report_observations import catalog_tag, make_observation, verified_observation, workspace_label


STAMP = "20261220_011608"
NAME = f"v2_insights_brief_{STAMP}.md"
START = "2026-12-20T01:00:00Z"
END = "2026-12-20T01:05:00Z"
SOURCE = "Lab .210 · P4.13 · admin-profile-210"
SCOPE = "mcp-host:" + "a" * 64


class ReportObservations(unittest.TestCase):
    def setUp(self):
        self.enterContext(chdir(self.enterContext(tempfile.TemporaryDirectory())))
        self.enterContext(patch.object(web_app, "_build_discovery_scope_metadata", return_value={"scope_key": SCOPE}))
        self.manifest = Path("output/discovery_sessions.json")

    def report(self, scope=SCOPE):
        path = web_app._discovery_scope_output_dir(scope) / NAME
        path.write_text("source", encoding="utf-8")
        return path

    def listing(self):
        return asyncio.run(web_app.list_reports(None))

    def archive(self, scope, count, *, day=1):
        folder = web_app._discovery_scope_output_dir(scope)
        sessions = []
        for index in range(count):
            stamp = (datetime(2026, 12, day) + timedelta(minutes=index)).strftime("%Y%m%d_%H%M%S")
            name = f"v2_insights_brief_{stamp}.md"
            (folder / name).write_text(f"Report {index}", encoding="utf-8")
            sessions.append({"scope_key": scope, "timestamp": stamp, "report_paths": [name]})
        return sessions

    def test_full_workspace_archive_survives_newer_runs_in_other_workspaces(self):
        own = self.archive(SCOPE, 103)
        first = own[0]
        stamp, name = first["timestamp"], first["report_paths"][0]
        path = web_app._discovery_scope_output_dir(SCOPE) / name
        first["report_observations"] = {name: make_observation(path, scope_key=SCOPE, source_scope=SOURCE, start=START)}
        foreign = self.archive("other", 101, day=2) + self.archive("other", 1)
        (web_app._discovery_scope_output_dir("other") / name).write_text("Private", encoding="utf-8")
        web_app.save_discovery_sessions(own + foreign)
        before = self.manifest.read_bytes()
        with patch.object(web_app, "_iter_catalog_artifact_paths", wraps=web_app._iter_catalog_artifact_paths) as scan:
            listing = self.listing()
            scan.assert_called_once_with(SCOPE, timestamp=None)
        self.assertEqual([s["timestamp"] for s in listing["sessions"]], [s["timestamp"] for s in reversed(own)])
        self.assertEqual(len(listing["reports"]), len(own))
        self.assertEqual(asyncio.run(web_app.get_discovery_sessions(None))["count"], len(own))
        self.assertEqual(asyncio.run(web_app.get_discovery_session(stamp, None))["files"][0]["name"], name)
        resolve = web_app._resolve_output_artifact_path
        with patch.object(web_app, "_resolve_output_artifact_path", wraps=resolve) as paths:
            opened = asyncio.run(web_app.get_report(name, None))
        self.assertEqual({call.args[0] for call in paths.call_args_list}, {name})
        self.assertEqual(opened["content"], "Report 0")
        self.assertEqual(opened["observation"]["source_scope"], SOURCE)
        self.assertEqual(self.manifest.read_bytes(), before)

    def test_new_collection_and_late_artifacts_preserve_entire_catalog(self):
        own = self.archive(SCOPE, 105)
        other = self.archive("other", 2)
        web_app.save_discovery_sessions(own + other)
        self.report()
        with patch.object(web_app, "load_environment_record"):
            web_app.register_discovery_session(
                timestamp=STAMP, overview=None, report_paths=[NAME], mcp_capabilities={},
                classifications={}, recommendations=[], suggested_use_cases=[], discovery_step_count=1,
                discovery_scope={"scope_key": SCOPE}, collection_window=(START, END),
            )
        self.assertEqual(len(json.loads(self.manifest.read_bytes())), 108)
        stamp = own[0]["timestamp"]
        folder = web_app._discovery_scope_output_dir(SCOPE)
        extra = f"custom_{stamp}.txt"
        (folder / extra).write_text("Saved later", encoding="utf-8")
        web_app._ensure_session_artifact_registered(stamp, extra, scope_key=SCOPE)
        summary = f"v2_ai_summary_{stamp}.json"
        (folder / summary).write_text("{}", encoding="utf-8")
        # A file alone cannot establish membership in a scoped workspace.
        orphan = "v2_insights_brief_20260101_000000.md"
        (folder / orphan).write_text("Unregistered", encoding="utf-8")
        sessions = web_app.load_discovery_sessions(scope_key=SCOPE)
        self.assertEqual(len(sessions), 106)
        self.assertEqual(sessions[-1]["report_paths"], own[0]["report_paths"] + [extra, summary])
        saved = json.loads(self.manifest.read_bytes())
        self.assertEqual(len(saved), 108)
        self.assertNotIn(orphan, json.dumps(saved))
        self.assertEqual(len(web_app.load_discovery_sessions(scope_key="other")), 2)
        self.assertEqual(web_app.load_discovery_sessions(scope_key=SCOPE, read_only=True), sessions)
        with patch.object(web_app, "save_discovery_sessions") as save:
            self.assertEqual(len(web_app.load_discovery_sessions()), 108)
            save.assert_not_called()

    def test_legacy_global_reconstruction_retains_all_runs_without_importing_into_a_workspace(self):
        global_scope = web_app.DISCOVERY_SCOPE_GLOBAL
        self.archive(global_scope, 102)
        (Path("output") / "v2_extra_20261201_143000.csv").write_text("Unsupported", encoding="utf-8")
        self.assertEqual(self.listing(), {"reports": [], "sessions": []})
        self.assertEqual(len(web_app.load_discovery_sessions(global_scope, read_only=True)), 102)
        self.assertFalse(self.manifest.exists())
        self.assertEqual(len(web_app.load_discovery_sessions(global_scope)), 102)
        self.assertEqual(len(json.loads(self.manifest.read_bytes())), 102)

    def test_repair_cannot_overwrite_a_registration_completed_during_the_scan(self):
        original = self.archive(SCOPE, 1)
        web_app.save_discovery_sessions(original)
        folder = web_app._discovery_scope_output_dir(SCOPE)
        summary = f"v2_ai_summary_{original[0]['timestamp']}.json"
        (folder / summary).write_text("{}", encoding="utf-8")
        scan = web_app._iter_catalog_artifact_paths

        def register_during_scan(scope, **options):
            self.report()
            web_app._ensure_session_artifact_registered(STAMP, NAME, scope_key=SCOPE)
            return scan(scope, **options)

        with patch.object(web_app, "_iter_catalog_artifact_paths", side_effect=register_during_scan):
            web_app.load_discovery_sessions(SCOPE)
        self.assertEqual(len(json.loads(self.manifest.read_bytes())), 2)
        sessions = web_app.load_discovery_sessions(SCOPE)
        self.assertEqual(sessions[0]["report_paths"], [NAME])
        self.assertIn(summary, sessions[1]["report_paths"])
        self.assertEqual(json.loads(self.manifest.read_bytes()), sessions)

    def test_unreadable_catalog_cannot_be_replaced_by_a_late_registration(self):
        self.report()
        self.manifest.write_bytes(b"[")
        self.assertEqual(self.listing(), {"reports": [], "sessions": []})
        with self.assertRaises(ValueError):
            web_app._ensure_session_artifact_registered(STAMP, NAME, scope_key=SCOPE)
        self.assertEqual(self.manifest.read_bytes(), b"[")

    def test_briefing_cutoff_is_explicit_scoped_and_separate_from_collection(self):
        self.report()
        with patch.object(web_app, "load_environment_record"):
            web_app.register_discovery_session(
                timestamp=STAMP, overview=None, report_paths=[NAME], mcp_capabilities={},
                classifications={}, recommendations=[], suggested_use_cases=[], discovery_step_count=1,
                discovery_scope={"scope_key": SCOPE, "briefing_cutoff": "2026-12-19T19:30:00-05:00"},
                collection_window=(START, END),
            )
        row = self.listing()["reports"][0]
        self.assertEqual(row["briefing_cutoff"], "2026-12-20T00:30:00Z")
        self.assertEqual(row["observation"]["end"], END)
        for bad in (None, "16:00", "2026-12-20T16:00", "2026-13-31T10:00Z", "2026-12-20T01:00-00:00",
                    "2026-12-20T01:00:01Z", "2026-12-20T01:00:00.000001Z", {}, 1):
            with self.subTest(value=bad):
                entry = {"scope_key": SCOPE, "timestamp": STAMP, "report_paths": [NAME], "briefing_cutoff": bad}
                web_app.save_discovery_sessions([entry])
                self.assertNotIn("briefing_cutoff", self.listing()["reports"][0])
                self.assertNotIn("briefing_cutoff", web_app._public_discovery_session(entry))

    def test_invalid_briefing_never_launches_a_worker(self):
        with patch.object(web_app, "_sync_runtime_state_from_disk"), \
                patch.object(web_app, "_launch_runtime_job_worker") as launch:
            with self.assertRaises(web_app.HTTPException) as error:
                asyncio.run(web_app.start_discovery(None, None, briefing_cutoff="2026-12-21T16:00"))
            self.assertEqual(error.exception.status_code, 422)
            launch.assert_not_called()

    def test_validated_utc_instant_window_clock_and_scope_only(self):
        path = self.report()
        for fields, expected in (
            ({"start": "2026-12-19T20:00:00-05:00"}, {"start": START}),
            ({"start": START, "end": END}, {"start": START, "end": END}),
            ({"time_utc": "00:04"}, {"time_utc": "00:04"}),
            ({}, {}),
        ):
            with self.subTest(fields=fields):
                record = make_observation(path, scope_key=SCOPE, source_scope=SOURCE, **fields)
                public = verified_observation(json.loads(json.dumps(record)), scope_key=SCOPE,
                                              name=NAME, file_stat=path.stat())
                self.assertEqual(public, {"kind": "observation", "source_scope": SOURCE,
                                          "start": None, "end": None, **expected})

    def test_invalid_inputs_and_tampered_manifest_are_not_observations(self):
        path = self.report()
        fields = {"scope_key": SCOPE, "source_scope": SOURCE}
        record = make_observation(path, **fields)
        for bad in (
            {"start": "2026-12-20T01:00:00"}, {"start": "2026-02-30T00:00Z"},
            {"start": "2026-12-19T23:00:00+00:60"}, {"end": END}, {"start": END, "end": START},
            {"start": START, "time_utc": "01:00"}, {"time_utc": "24:00"}, {"time_utc": "9:30"},
            {"kind": "creation"}, {"kind": "collection", "start": START}, {"kind": ["unknown"]},
            {"source_scope": "https://remote.invalid"}, {"source_scope": "one\ntwo"},
            {"source_scope": "/private/path"}, {"source_scope": "secret: value"},
            {"source_scope": SCOPE}, {"source_scope": "x" * 130},
        ):
            with self.subTest(fields=bad):
                with self.assertRaises(ValueError):
                    make_observation(path, **{**fields, **bad})
                self.assertIsNone(verified_observation({**record, **bad}, scope_key=SCOPE,
                                                       name=NAME, file_stat=path.stat()))

    def test_private_workspace_identifiers_are_not_display_labels(self):
        for label in (SCOPE, "Unknown · __no_mcp__", "mcp-host:other", "../folder", "https://remote.invalid",
                      "password: sample", "", None):
            self.assertEqual(workspace_label({"scope_label": label}, SCOPE), "Current workspace")
        self.assertEqual(workspace_label({"scope_label": SCOPE, "active_mcp_config_name": "Hazel"}, SCOPE), "Hazel")

    def test_listing_uses_only_manifest_and_stats_and_excludes_foreign_or_later_sources(self):
        path = self.report()
        other = "mcp-host:" + "b" * 64
        foreign = self.report(other)
        own = make_observation(path, scope_key=SCOPE, source_scope="Tamarind · training", time_utc="23:40")
        hidden = make_observation(foreign, scope_key=other, source_scope="Other profile", start=START)
        web_app.save_discovery_sessions([
            {"timestamp": STAMP, "scope_key": SCOPE, "scope_label": "Hazel",
             "report_paths": [NAME], "report_observations": {NAME: own}},
            {"timestamp": STAMP, "scope_key": other, "scope_label": "Other profile",
             "report_paths": [NAME], "report_observations": {NAME: hidden}},
        ])
        later = path.with_name(f"v2_ai_summary_{STAMP}.json")
        later.write_text("{}", encoding="utf-8")
        with patch("builtins.open", wraps=open) as opened, \
                patch.object(Path, "open", side_effect=AssertionError("Unexpected body read")), \
                patch.object(web_app, "save_discovery_sessions") as save:
            result = self.listing()
        opened.assert_called_once_with(self.manifest, "r", encoding="utf-8")
        save.assert_not_called()
        self.assertNotIn("Other profile", json.dumps(result))
        self.assertNotIn("report_observations", json.dumps(result))
        self.assertNotIn("revision", json.dumps(result))
        reports = {r["name"]: r for r in result["reports"]}
        self.assertEqual(reports[NAME]["observation"]["time_utc"], "23:40")
        self.assertEqual(reports[NAME]["workspace_label"], "Hazel")
        self.assertNotIn("observation", reports[later.name])
        self.assertNotIn("report_observations", json.dumps(asyncio.run(web_app.get_discovery_sessions(None))))
        self.assertNotIn("report_observations", json.dumps(asyncio.run(web_app.get_discovery_session(STAMP, None))))

    def test_same_stat_with_wrong_scope_or_filename_and_same_size_replacement(self):
        path = self.report()
        record = make_observation(path, scope_key=SCOPE, source_scope=SOURCE, start=START)
        info = path.stat()
        self.assertIsNone(verified_observation(record, scope_key="other", name=NAME, file_stat=info))
        self.assertIsNone(verified_observation(record, scope_key=SCOPE, name="other.md", file_stat=info))
        replacement = path.with_name("new.md")
        replacement.write_text("change", encoding="utf-8")
        os.utime(replacement, ns=(info.st_atime_ns, info.st_mtime_ns))
        replacement.replace(path)
        self.assertIsNone(verified_observation(record, scope_key=SCOPE, name=NAME, file_stat=path.stat()))

    def test_windows_path_and_handle_share_creation_time_despite_different_ctime(self):
        values = dict(st_mode=0o100600, st_dev=7, st_ino=5, st_size=6, st_mtime_ns=40, st_birthtime_ns=10)

        def tag(ctime, **changes):
            info = SimpleNamespace(st_ctime_ns=ctime, **{**values, **changes})
            return catalog_tag(scope_key=SCOPE, name=NAME, file_stat=info)

        with patch("report_observations.os", SimpleNamespace(name="nt")):
            listed = tag(10)
            self.assertEqual(listed, tag(60))
            for field in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_birthtime_ns"):
                self.assertNotEqual(listed, tag(60, **{field: 99}), field)
            del values["st_birthtime_ns"]
            self.assertEqual(listed, tag(10))  # Older Windows path receipt.
        values["st_birthtime_ns"] = 10
        with patch("report_observations.os", SimpleNamespace(name="posix")):
            self.assertNotEqual(tag(10), tag(60))

    def test_report_has_same_catalog_revision_at_listing_and_read_after_utime(self):
        path = self.report()
        # Separate creation and metadata changes, as a restore does.
        os.utime(path, (1_600_000_000, 1_600_000_000))
        listed = catalog_tag(scope_key=SCOPE, name=NAME, file_stat=path.lstat())
        with path.open("rb") as stream:
            opened = catalog_tag(scope_key=SCOPE, name=NAME, file_stat=os.fstat(stream.fileno()))
        self.assertEqual(listed, opened)

    def test_untimed_read_detects_replacement_with_identical_size_and_mtime(self):
        path = self.report()
        web_app.save_discovery_sessions([{"timestamp": STAMP, "scope_key": SCOPE, "report_paths": [NAME]}])
        info = path.stat()
        row = self.listing()["reports"][0]
        self.assertNotIn("observation", row)
        tag = row["catalog_tag"]
        self.assertRegex(tag, r"^[0-9a-f]{64}$")
        self.assertNotEqual(tag, catalog_tag(scope_key="other", name=NAME, file_stat=info))
        self.assertNotEqual(tag, catalog_tag(scope_key=SCOPE, name="other.md", file_stat=info))
        opened = asyncio.run(web_app.get_report(NAME, None))
        self.assertEqual(set(opened), {"type", "content", "spl_queries", "catalog_tag"})
        self.assertEqual(opened["catalog_tag"], tag)

        replacement = path.with_name("new.md")
        replacement.write_text("change", encoding="utf-8")
        os.utime(replacement, ns=(info.st_atime_ns, info.st_mtime_ns))
        replacement.replace(path)
        changed = asyncio.run(web_app.get_report(NAME, None))
        self.assertEqual(changed["content"], "change")
        self.assertNotEqual(changed["catalog_tag"], tag)
        current = self.listing()["reports"][0]
        self.assertEqual(current["catalog_tag"], changed["catalog_tag"])
        self.assertEqual(current["size_bytes"], row["size_bytes"])
        self.assertEqual(current["modified_at"], row["modified_at"])
        self.assertNotIn("catalog_tag", self.manifest.read_text(encoding="utf-8"))

    def test_restore_rechecks_only_copied_collection_and_preserves_private_manifest(self):
        path = self.report()
        with patch.object(web_app, "load_environment_record"):
            web_app.register_discovery_session(
                timestamp=STAMP, overview=None, report_paths=[NAME], mcp_capabilities={},
                classifications={}, recommendations=[], suggested_use_cases=[], discovery_step_count=1,
                discovery_scope={"scope_key": SCOPE, "briefing_cutoff": START}, collection_window=(START, END),
            )
        self.enterContext(patch.object(web_app, "_restored_reports", {}))
        before = self.manifest.read_bytes()
        with patch.object(web_app.report_observations, "_collection_digest", side_effect=AssertionError):
            asyncio.run(web_app.recover_report_timing())
        orig = path.rename(path.with_name("original.md"))
        path.write_bytes(orig.read_bytes())
        self.assertNotIn("observation", self.listing()["reports"][0])
        asyncio.run(web_app.recover_report_timing())
        with patch.object(web_app.report_observations, "_collection_digest", side_effect=AssertionError):
            listing = self.listing()
            row = listing["reports"][0]
            opened = asyncio.run(web_app.get_report(NAME, None))
        self.assertEqual(row["observation"]["end"], END)
        self.assertEqual(row["briefing_cutoff"], START)
        self.assertEqual(row["observation"], opened["observation"])
        self.assertNotIn("collection_sha256", json.dumps([listing, opened]))
        self.assertEqual(self.manifest.read_bytes(), before)
        # The exact receipt is part of the binding even after a successful startup.
        self.manifest.write_bytes(before.replace(END.encode(), START.encode()))
        self.assertNotIn("observation", self.listing()["reports"][0])
        asyncio.run(web_app.recover_report_timing())
        self.assertFalse(web_app._restored_reports)
        self.manifest.write_bytes(before)
        asyncio.run(web_app.recover_report_timing())
        path.write_bytes(b"change")
        self.assertNotIn("observation", asyncio.run(web_app.get_report(NAME, None)))
        os.utime(path, ns=(orig.stat().st_atime_ns, orig.stat().st_mtime_ns))
        asyncio.run(web_app.recover_report_timing())
        self.assertNotIn("observation", self.listing()["reports"][0])

    def test_no_recovery_from_foreign_scope_rename_link_or_unstamped_backup(self):
        path = self.report()
        record = make_observation(path, scope_key=SCOPE, source_scope=SOURCE,
                                  kind="collection", start=START, end=END)
        recover = web_app.report_observations.restored_revision
        foreign = "mcp-host:" + "b" * 64
        copy = self.report(foreign)
        renamed = path.rename(path.with_name("other.md"))
        self.assertIsNone(recover(copy, record, scope_key=foreign))
        self.assertIsNone(recover(copy, dict(record, scope_key=foreign), scope_key=foreign))
        self.assertIsNone(recover(renamed, record, scope_key=SCOPE))
        path.symlink_to(renamed.name)
        with self.assertRaises(ValueError):
            recover(path, record, scope_key=SCOPE)
        legacy = dict(record)
        del legacy["collection_sha256"]
        self.assertIsNone(recover(copy, legacy, scope_key=SCOPE))

    def test_only_original_run_files_have_a_collection_window(self):
        path = self.report()
        with patch.object(web_app, "load_environment_record"):
            web_app.register_discovery_session(
                timestamp=STAMP, overview=None, report_paths=[NAME], mcp_capabilities={},
                classifications={}, recommendations=[], suggested_use_cases=[], discovery_step_count=1,
                discovery_scope={"scope_key": SCOPE, "scope_label": "Hazel"}, collection_window=(START, END),
            )
        self.assertEqual(self.listing()["reports"][0]["observation"],
                         {"kind": "collection", "start": START, "end": END, "source_scope": "Hazel"})
        read = asyncio.run(web_app.get_report(NAME, None))
        self.assertEqual(read["observation"], self.listing()["reports"][0]["observation"])
        self.assertNotIn("revision", read["observation"])
        self.assertNotIn("catalog_tag", read)
        self.assertNotIn("catalog_tag", self.listing()["reports"][0])
        path.write_text("updated", encoding="utf-8")
        changed = asyncio.run(web_app.get_report(NAME, None))
        self.assertNotIn("observation", changed)
        self.assertEqual(changed["content"], "updated")
        current = self.listing()["reports"][0]
        self.assertNotIn("observation", current)
        self.assertEqual(changed["catalog_tag"], current["catalog_tag"])

    def test_empty_and_reconstructed_legacy_catalog_never_write_or_infer_observation(self):
        self.assertEqual(self.listing(), {"reports": [], "sessions": []})
        self.assertFalse(self.manifest.parent.exists())
        self.report(web_app.DISCOVERY_SCOPE_GLOBAL)
        with patch.object(web_app, "_build_discovery_scope_metadata", return_value={"scope_key": web_app.DISCOVERY_SCOPE_GLOBAL}):
            report = self.listing()["reports"][0]
        self.assertNotIn("observation", report)
        self.assertEqual(report["workspace_label"], "Global")
        self.assertFalse(self.manifest.exists())
