"""Offline exact-window and cadence checks for caller-scoped evidence."""

from datetime import datetime
import json
from pathlib import Path
import sys
import unittest

from pydantic import ValidationError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from capabilities import companion_evidence, evidence, plugin_checks


PACKS = json.loads((ROOT / "plugins/m26_14_advisor/plugin.json").read_text())["packs"]
EVENTS = next(pack for pack in PACKS if pack["kind"] == "events")
SETTINGS = next(pack for pack in PACKS if pack["kind"] == "settings")
END = 1_700_000_000
START = END - 3600
NOW = END + 90 * 86400
BOUNDS = dict(replay_earliest_epoch=START, replay_latest_epoch=END)


def event(**overrides):
    return dict(dict(match_count=3, earliest_epoch=START, latest_epoch=END,
                     newest_event_epoch=END - 300, observed_at_epoch=NOW), **overrides)


class ExactWindowTests(unittest.TestCase):
    def test_recheck_preserves_bounds_and_query_but_has_a_new_request(self):
        base = dict(pack_id=EVENTS["id"], earliest="-1h")
        initial, first = plugin_checks.plan(EVENTS, plugin_checks.Validation(**base), END)
        selection = plugin_checks.Validation(**base, **BOUNDS, cadence_minutes=5)
        replay, second = plugin_checks.plan(EVENTS, selection, NOW)
        self.assertEqual(initial, replay)
        self.assertFalse(first["replayed"])
        self.assertTrue(second["replayed"])
        self.assertEqual(datetime.fromisoformat(second["requested_at"]).timestamp(), NOW)
        self.assertEqual((second["earliest_epoch"], second["latest_epoch"]), (START, END))
        before, after = (companion_evidence.arguments(EVENTS, w) for w in (first, second))
        self.assertEqual(set(after), companion_evidence.FIELDS)
        self.assertNotEqual(before.pop("request_id"), after.pop("request_id"))
        self.assertEqual(before, after)
        shifted = event(earliest_epoch=START + 1, latest_epoch=END + 1)
        reply = {"result": {"structuredContent": {"complete": True, "results": [shifted]}}}
        _, complete, _ = plugin_checks.read_receipt(reply, second)
        self.assertFalse(complete)
        self.assertFalse(second["verified"])

    def test_integer_inputs_only_and_both_bounds_required(self):
        for key in BOUNDS:
            with self.subTest(key=key), self.assertRaises(ValidationError):
                plugin_checks.Validation(pack_id=EVENTS["id"], **{key: BOUNDS[key]})
        for key, value in dict(BOUNDS, cadence_minutes=5).items():
            upper = 43_200 if key == "cadence_minutes" else 99_999_999_999
            for bad in (None, True, -1, 0, float(value), str(value), upper + 1):
                with self.subTest(key=key, bad=bad), self.assertRaises(ValidationError):
                    plugin_checks.Validation(pack_id=EVENTS["id"], **{**BOUNDS, key: bad})

    def test_reject_changed_duration_future_windows_and_settings_overrides(self):
        future = dict(replay_earliest_epoch=NOW - 3599, replay_latest_epoch=NOW + 1)
        for pack, changes in (
            (EVENTS, dict(BOUNDS, replay_earliest_epoch=START - 1)),
            (EVENTS, dict(BOUNDS, replay_earliest_epoch=END + 1)),
            (EVENTS, future), (SETTINGS, BOUNDS), (SETTINGS, dict(cadence_minutes=1)),
        ):
            request = plugin_checks.Validation(pack_id=pack["id"], earliest="-1h", **changes)
            with self.subTest(changes=changes), self.assertRaises(plugin_checks.CheckFailure) as caught:
                plugin_checks.plan(pack, request, NOW)
            self.assertEqual(caught.exception.code, 422)

    def test_max_window_and_cadence_are_inclusive(self):
        for duration in ("-30d", "-720h"):
            request = plugin_checks.Validation(pack_id=EVENTS["id"], earliest=duration, cadence_minutes=43_200,
                                               replay_earliest_epoch=END - 30 * 86400, replay_latest_epoch=END)
            _, window = plugin_checks.plan(EVENTS, request, NOW)
            self.assertEqual(window["earliest_epoch"], END - 30 * 86400)


class CadenceTests(unittest.TestCase):
    def test_age_at_end_of_original_window_and_no_automatic_threshold(self):
        for minutes, status, verdict in ((None, "observed", "not_set"), (1, "stale", "exceeded"),
                                         (5, "observed", "within"), (61, "observed", "window_too_short")):
            with self.subTest(minutes=minutes):
                result = evidence.summarize(EVENTS, [event()], complete=True, window_seconds=3600,
                                            cadence_minutes=minutes)
                self.assertEqual(result["status"], status)
                self.assertEqual(result["cadence_status"], verdict)
                self.assertEqual(result["age_seconds"], 300)
                self.assertEqual(result["cadence_minutes"], minutes)
                self.assertEqual(result["freshness_seconds"], minutes * 60 if minutes else None)
                if minutes == 61:
                    self.assertIn("exceeds this window", " ".join(result["limitations"]))

    def test_zero_partial_and_invalid_windows_never_get_a_cadence_verdict(self):
        zero = event(match_count=0, newest_event_epoch=None)
        for row, complete, expected in ((zero, True, "gap"), (zero, False, "partial"), (event(), False, "partial"),
                                        (event(newest_event_epoch=END), True, "out_of_scope")):
            with self.subTest(expected=expected):
                result = evidence.summarize(EVENTS, [row], complete=complete, window_seconds=3600, cadence_minutes=1)
                self.assertEqual(result["status"], expected)
                self.assertEqual(result["cadence_status"], "unverified")
                self.assertNotIn("age_seconds", result)
