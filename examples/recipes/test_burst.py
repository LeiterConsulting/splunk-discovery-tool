import unittest

from ..fixture import load_example
from ..web_traffic import BUNDLE
from .burst import windows


class BurstTests(unittest.TestCase):
    def setUp(self):
        self.example = load_example(BUNDLE)

    def test_peak_and_shift(self):
        _, on_time = windows(self.example, 0)
        _, shifted = windows(self.example, 120)
        self.assertEqual(len(on_time), 12)
        self.assertEqual(len(shifted), 11)
        self.assertTrue(all(row[2] == 10 for row in on_time + shifted))
        self.assertEqual([row for row in on_time if row[3] >= 3],
                         [("10:10", "10:15", 10, 3, {"cart": 1, "checkout": 2})])
        self.assertEqual(max(row[3] for row in shifted), 2)
        self.assertEqual(sum(row[3] for row in shifted), 9)
        self.assertEqual(sum(row[2] for row in shifted), 110)

    def test_incomplete_reply_rejected(self):
        self.example.inputs["response"]["result"]["structuredContent"]["results"].pop()
        with self.assertRaisesRegex(ValueError, "MCP response disagrees"):
            windows(self.example, 0)

    def test_latest_exclusive(self):
        sample = self.example.inputs
        sample["events"][-1]["_time"] = sample["request"]["params"]["arguments"]["latest_time"]
        with self.assertRaisesRegex(ValueError, "outside"):
            windows(self.example, 0)

    def test_aggregate_blind_spot(self):
        # Move a failed checkout request from 10:10 to 10:20 by swapping timestamps.
        events = self.example.inputs["events"]
        before, onset = windows(self.example, 0)
        a, b = events[20], events[40]
        self.assertEqual((a["service"], b["service"], a["is_error"], b["is_error"]),
                         ("checkout", "checkout", "1", "0"))
        a["_time"], b["_time"] = b["_time"], a["_time"]
        after, changed = windows(self.example, 0)
        self.assertEqual(before, after)
        self.assertEqual(max(r[3] for r in onset), 3)
        self.assertEqual(max(r[3] for r in changed), 2)
