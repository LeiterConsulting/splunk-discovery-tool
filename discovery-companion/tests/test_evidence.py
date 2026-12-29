import hashlib
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import discovery_evidence as evidence
from discovery_lab import LabError
import package_lab


class Native:
    def __init__(self):
        self.user = "analyst"

    def request(self, path):
        assert path == "/services/authentication/current-context"
        return {"entry": [{"content": {"username": self.user, "capabilities": ["search"]}}]}


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.native = Native()
        self.catalog = package_lab.evidence_catalog()
        self.key = "network_visibility_coverage"
        self.args = dict(schema_version="1", request_id="7" * 32, check_id=self.key,
                         query_sha256=self.catalog[self.key][1], earliest_epoch="1710000000", latest_epoch="1710003600")

    def check(self, users=("analyst",), **changes):
        return evidence.run_check(self.native, "analyst", users, {**self.args, **changes}, self.catalog)

    @patch("discovery_evidence.event_aggregate")
    def test_scope_version_and_arguments_before_dispatch(self, event):
        for change in (dict(users=()), dict(users=("*",)), dict(schema_version="2"), dict(query="unreviewed"),
                       dict(query_sha256="0" * 64), dict(request_id=""), dict(check_id="unknown"),
                       dict(latest_epoch="99999999999"), dict(earliest_epoch="0"), dict(earliest_epoch="1700000000")):
            with self.subTest(change=change), self.assertRaises(LabError):
                self.check(**change)
        self.native.user = "another"
        with self.assertRaises(LabError):
            self.check()
        event.assert_not_called()

    @patch("discovery_evidence.event_aggregate")
    def test_exact_catalog_check_and_recheck(self, event):
        self.assertEqual(len(self.catalog), 8)
        self.assertEqual(set(self.args), set(package_lab.evidence_definition()["inputSchema"]["required"]))
        event.return_value = ({"match_count": 0}, {"dispatch_state": "DONE"})
        receipt = self.check()
        self.assertEqual(receipt["principal"], "analyst")
        self.assertTrue(receipt["complete"])
        self.assertEqual(receipt["query_sha256"], hashlib.sha256(event.call_args.args[3].encode()).hexdigest())
        def change(*_):
            self.native.user = "other"
            return event.return_value
        event.side_effect = change
        with self.assertRaises(LabError):
            self.check()

    @patch("discovery_evidence.settings_aggregate")
    def test_settings_have_no_historical_bounds(self, settings):
        key = "retention_and_searchability"
        args = dict(check_id=key, query_sha256=self.catalog[key][1])
        with self.assertRaises(LabError):
            self.check(**args)
        settings.assert_not_called()
        settings.return_value = ({"inspected_count": 20}, {"pages": 1})
        self.assertEqual(self.check(**args, earliest_epoch="0", latest_epoch="0")["kind"], "settings")
