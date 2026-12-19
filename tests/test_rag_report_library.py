"""Coverage of Discovery reports must track the workspace, independently of import limits."""

import base64
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from capabilities.install_manager import CapabilityManager
from capabilities.models import CapabilityConfig
from capabilities.rag.indexer import ArtifactSourceIndexer
from capabilities.registry import CapabilityRegistry
from config_manager import ConfigManager


def indexer_for(root: Path, **options):
    definition = CapabilityRegistry().get_definition("rag_chromadb")
    config = CapabilityConfig(name=definition.name, installed=True, enabled=True, config={
        **definition.default_config, "source_dir": str(root), "storage_dir": str(root / "rag/chromadb"),
        "max_files": 2, "max_documents": 3, **options,
    })
    return ArtifactSourceIndexer(config, definition)


def report(root, n, sections=4):
    path = root / f"v2_operator_runbook_20261201_{n:06}.md"
    path.write_text("\n".join(
        f"## Marker{n:06} section {i}\nMonitor queue pressure in this environment before escalation."
        for i in range(sections)
    ), encoding="utf-8")
    return path


class ReportCoverageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.indexer = indexer_for(self.root)

    def test_independent_file_and_passage_limits(self):
        files = {report(self.root, n, 10).name for n in range(40)}
        for n in range(4):
            path = self.root / f"reference{n}.md"
            path.write_text("A reference with enough text to index this entire passage.\n\n" * 2)
            os.utime(path, (100 + n, 100 + n))
        docs = self.indexer.collect_documents()
        self.assertEqual({d.source_name for d in docs}, files | {"reference2.md", "reference3.md"})
        self.assertEqual(len(docs), 40 * 8 + 3)
        self.assertEqual(len(self.indexer._select_source_files()), 42)
        self.indexer.config.config.update(max_files=1, max_documents=1, max_scan_chars=65, max_document_chars=50)
        docs = self.indexer.collect_documents()
        self.assertEqual(len(docs), 41)
        self.assertTrue(all(len(d.content) <= 50 for d in docs))

    def test_membership_is_scoped_and_only_supported_top_level_files_expand(self):
        def workspace(scope):
            path = self.root / "scopes" / base64.urlsafe_b64encode(scope.encode()).decode().rstrip("=")
            path.mkdir(parents=True)
            return path

        a, b = "mcp-host:alpha", "mcp-host:beta"
        left, right = workspace(a), workspace(b)
        legacy = "custom_20261201_000001.txt"
        (self.root / "discovery_sessions.json").write_text(json.dumps([
            {"scope_key": a, "timestamp": "20261201_000001", "report_paths": [legacy]},
            {"scope_key": b, "timestamp": "20261201_000002", "report_paths": ["foreign_20261201_000002.txt"]},
        ]))
        (left / legacy).write_text("Text of a saved report in the current workspace only.")
        local = report(left, 1)
        report(right, 2)
        (left / "v2_link_20261201_000001.md").symlink_to(local)
        (left / "v2_image_20261201_000001.png").write_bytes(b"image")
        for folder in ["chat_data", "chat_memory", "runtime_jobs", "environment_memory", "knowledge_library"]:
            (left / folder).mkdir()
            report(left / folder, 1)
        (left / "foreign_20261201_000002.txt").write_text("unregistered")
        plan = indexer_for(left)._source_plan()
        self.assertEqual(set(plan.reports), {local, left / legacy})
        self.assertEqual([path.name for path in plan.other], ["foreign_20261201_000002.txt"])
        self.assertEqual(self.indexer._select_source_files(), [])

    def test_batched_publication_checks_the_final_count(self):
        for n in range(40):
            report(self.root, n)
        collection = Mock()
        collection.count.return_value = 159
        with self.assertRaisesRegex(RuntimeError, "count mismatch"):
            self.indexer._populate_collection(collection, "test")
        self.assertEqual([len(x.kwargs["ids"]) for x in collection.upsert.call_args_list], [64, 64, 32])

    @unittest.skipUnless(importlib.util.find_spec("chromadb"), "optional Chroma integration")
    def test_rebuild_always_reopens_under_the_31_collection_name(self):
        from chromadb import PersistentClient
        from capabilities.rag.indexer import HashEmbeddingFunction

        for n in range(3):
            report(self.root, n)
            published = self.indexer.reindex()
            base = self.indexer.get_collection_name()
            self.assertEqual(published["collection_name"], base)
            self.assertNotIn("pending_collection_id", published)
            # The 3.1 reader ignores the name in the summary.
            client = PersistentClient(path=str(self.indexer.get_storage_dir()))
            legacy = client.get_collection(name=base, embedding_function=HashEmbeddingFunction())
            self.assertEqual(legacy.count(), 4 * (n + 1))
            self.assertTrue(any(f"Marker{n:06}" in text for text in legacy.get()["documents"]))

    @unittest.skipUnless(importlib.util.find_spec("chromadb"), "optional Chroma integration")
    def test_interrupted_rename_recovers_only_the_published_id_before_and_after_move(self):
        from chromadb.api.models.Collection import Collection
        from incognito.vault import write_private_file

        def interrupt_final_summary(path, data):
            if "pending_collection_id" not in json.loads(data):
                raise OSError("final write interrupted")
            write_private_file(path, data)

        report(self.root, 0)
        self.indexer.reindex()
        for n, failure in enumerate((
            patch.object(Collection, "modify", side_effect=OSError("rename interrupted")),
            patch("capabilities.rag.indexer.write_private_file", side_effect=interrupt_final_summary),
        ), start=1):
            report(self.root, n)
            with failure, self.assertRaisesRegex(RuntimeError, "Retry reindexing"):
                self.indexer.reindex()
            reopened = indexer_for(self.root)
            self.assertEqual(reopened.get_index_freshness()["state"], "outdated")
            marker = f"Marker{n:06}"
            self.assertTrue(any(marker in c.snippet for c in reopened._query_chunks(marker, 6)[1]))
            self.assertEqual(reopened.reindex()["collection_name"], reopened.get_collection_name())
            self.assertEqual(reopened.get_index_freshness()["state"], "current")

    def test_unrecognized_pending_id_cannot_overwrite_either_collection(self):
        base = self.indexer.get_collection_name()
        client = Mock()
        client.list_collections.return_value = [base, base + "_next"]
        client.get_collection.return_value.id = "unrelated"
        summary = {"collection_name": base + "_next", "pending_collection_id": "published"}
        with self.assertRaisesRegex(RuntimeError, "could not be identified"):
            self.indexer._serving_name(summary, client)

    @unittest.skipUnless(importlib.util.find_spec("chromadb"), "optional Chroma integration")
    def test_real_growth_retrieval_removal_and_failed_publication(self):
        first = report(self.root, 0)
        original = self.indexer.reindex()
        self.assertEqual(original["document_count"], 4)
        for n in range(1, 40):
            last = report(self.root, n)
            os.utime(last, (50, 50))
        self.assertEqual(self.indexer.get_index_freshness()["reason"], "report_library")
        empty = report(self.root, 40, 0)
        (self.root / "v2_ai_summary_20261201_000040.json").write_text(json.dumps({"ai_summary": "Summary passage"}))
        latest = self.indexer.reindex()
        self.assertEqual(latest["report_library"], {"eligible_files": 42, "indexed_files": 41, "passages": 161})
        self.assertEqual(self.indexer.get_index_freshness()["state"], "current")
        reopened = indexer_for(self.root)
        for marker in ("Marker000000", "Marker000039"):
            _, chunks = reopened._query_chunks(marker, max_chunks=20)
            self.assertTrue(any(marker in chunk.snippet for chunk in chunks))
            self.assertLessEqual(len(chunks), 6)

        first.unlink()
        empty.unlink()
        self.assertEqual(reopened.get_index_freshness()["reason"], "report_library")
        with patch("capabilities.rag.indexer.write_private_file", side_effect=OSError("publication failure")):
            with self.assertRaisesRegex(OSError, "publication failure"):
                reopened.reindex()
        self.assertEqual(reopened.get_index_summary(), latest)
        self.assertTrue(any("Marker000039" in c.snippet for c in reopened._query_chunks("Marker000039")[1]))
        final = reopened.reindex()
        self.assertEqual(final["report_library"], {"eligible_files": 40, "indexed_files": 40, "passages": 157})
        self.assertFalse(any("Marker000000" in c.snippet for c in reopened._query_chunks("Marker000000")[1]))
        self.assertEqual(reopened.get_index_freshness()["state"], "current")

    def test_cannot_publish_when_catalog_is_unreadable_or_changes_mid_build(self):
        report(self.root, 1)
        collection = Mock()
        collection.count.return_value = 4
        collection.upsert.side_effect = lambda **kwargs: report(self.root, 2)
        with self.assertRaisesRegex(RuntimeError, "changed during indexing"):
            self.indexer._populate_collection(collection, "test")
        (self.root / "discovery_sessions.json").write_text("[")
        self.assertEqual(self.indexer.get_index_freshness()["reason"], "library_unavailable")
        with self.assertRaises(ValueError):
            self.indexer._source_plan()

    def test_unreadable_report_cannot_be_published_as_empty(self):
        report(self.root, 1)
        with patch.object(Path, "open", side_effect=PermissionError):
            with self.assertRaisesRegex(OSError, "Report Library file"):
                self.indexer._populate_collection(Mock(), "test")

    def test_old_capped_index_migrates_at_first_search(self):
        self.indexer.get_storage_dir().mkdir(parents=True)
        self.indexer.get_summary_path().write_text(json.dumps({
            "index_schema_version": 2, "document_count": 80, "last_indexed_at": "2026-10-01T00:00:00+00:00",
        }))
        with patch.object(self.indexer, "reindex", return_value={"document_count": 100}) as rebuild:
            self.assertEqual(self.indexer._ensure_asset_index_current()["document_count"], 100)
            rebuild.assert_called_once()

    def test_health_and_totals_follow_the_workspace_without_changing_global_health(self):
        previous = Path.cwd()
        self.addCleanup(os.chdir, previous)
        os.chdir(self.root)
        manager = CapabilityManager(ConfigManager(str(self.root / "config.encrypted")))
        config = manager.config_manager.get_capability("rag_chromadb")
        config.installed = config.enabled = True
        config.health_message = "Global index uses an older format."
        first = Path("output/scopes/first")
        second = Path("output/scopes/second")
        second.mkdir(parents=True)
        indexer = indexer_for(first)
        indexer.get_storage_dir().mkdir(parents=True)
        indexer.get_summary_path().write_text(json.dumps({
            "index_schema_version": indexer.INDEX_SCHEMA_VERSION, "document_count": 161,
            "last_indexed_at": "2026-12-01T00:00:00+00:00",
        }))
        with patch.object(manager.health_service, "_missing_modules", return_value=[]):
            ready = manager.get_capability_state("rag_chromadb", refresh_health=True, discovery_dir=first)
            empty = manager.get_capability_state("rag_chromadb", discovery_dir=second)
        self.assertEqual(ready["index_freshness"]["state"], "current")
        self.assertEqual(ready["health_message"], "Ready. Chat can search the Knowledge Base.")
        self.assertIn("not been indexed", empty["health_message"])
        self.assertEqual(manager.get_summary(states={"first": ready, "second": empty})["ready"], 1)
        self.assertEqual(manager.config_manager.get_capability("rag_chromadb").health_message, "Global index uses an older format.")
