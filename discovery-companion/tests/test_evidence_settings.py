"""Offline caller-bound GET fixtures for the three fixed settings checks."""

from unittest import TestCase
from unittest.mock import Mock, call, patch

from discovery_evidence_settings import settings_aggregate
from discovery_lab import LabError


RETENTION = "retention_and_searchability"
ALERTS = "alert_and_detection_posture"
IOC = "ioc_and_anomaly_signals"
INDEXES = "/services/data/indexes"
SEARCHES = "/servicesNS/-/-/saved/searches"


def index(i, value):
    return {"name": "private-index-%04d" % i, "content": {"frozenTimePeriodInSecs": value}}


def saved(title, disabled, owner="private-owner", **content):
    return {"name": title, "acl": {"owner": owner, "app": "private-app"},
            "content": {"disabled": disabled, **content}}


def page(rows, offset=0):
    return {"entry": rows[offset:offset + 200], "paging": {"offset": offset, "total": len(rows)}}


class SettingsTests(TestCase):
    def aggregate(self, check_id, rows, checked, matches, **fields):
        offsets = list(range(0, len(rows), 200)) or [0]
        request = Mock(side_effect=[page(rows, i) for i in offsets] * 2)
        with patch("discovery_evidence_settings.time.time", return_value=1800000000.5):
            row, proof = settings_aggregate(request, check_id)
        path = INDEXES if check_id == RETENTION else SEARCHES
        calls = [call(path, count="200", offset=str(i), sort_key="name", sort_dir="asc") for i in offsets]
        self.assertEqual(request.call_args_list, calls * 2)
        # The exact shape also excludes internal identities, fingerprints and native definitions.
        self.assertEqual(row, dict(inspected_count=len(rows), checked_count=checked, match_count=matches,
                                   observed_at_epoch=1800000000, **fields))
        self.assertEqual(proof, dict(total=len(rows), pages=len(offsets), page_size=200, stable=True))

    def refused(self, check_id, *replies):
        request = Mock(side_effect=replies)
        with self.assertRaises(LabError) as error:
            settings_aggregate(request, check_id)
        self.assertEqual((error.exception.status, str(error.exception)), (503, "incomplete_inventory"))
        self.assertEqual(request.call_count, len(replies))

    def test_unknown_check_never_reaches_native_get(self):
        request = Mock()
        for check_id in (None, [], "event_timestamp_freshness", "/services/data/indexes"):
            with self.assertRaises(LabError) as error:
                settings_aggregate(request, check_id)
            self.assertEqual(error.exception.status, 400)
        request.assert_not_called()

    def test_two_stable_passes_at_boundaries_and_beyond_original_pack_limit(self):
        for n in (0, 1, 200, 201, 500, 501, 5000):
            with self.subTest(n=n):
                self.aggregate(RETENTION, [index(i, i) for i in range(n)], n, n,
                               **({"min_seconds": 0, "max_seconds": n - 1} if n else {}))
        self.refused(RETENTION, page([index(i, i) for i in range(5001)]))

    def test_retention_filter_handles_zero_integral_numbers_and_unreadable_intervals(self):
        values = [0, " 60 ", "120.0", "1e3", 45.0, "1.5", -1, None, False, "bad", "NaN", "1e400"]
        self.aggregate(RETENTION, [index(i, value) for i, value in enumerate(values)], 5, 5,
                       min_seconds=0, max_seconds=1000)
        self.aggregate(RETENTION, [{"name": "private", "content": {}}], 0, 0)

    def test_enabled_alerts_count_zero_threshold_and_require_all_three_settings(self):
        def alert(i, track=False, kind=" Always ", threshold=" ", disabled=" FaLsE "):
            return saved("private-%02d" % i, disabled, alert_type=kind, alert_threshold=threshold,
                         **{"alert.track": track})

        rows = [alert(0), alert(1, threshold=0), alert(2, track=" TRUE "), alert(3, kind="number of events"),
                alert(4, track="unknown"), alert(5, kind=" "), alert(6, threshold=None), alert(7, disabled=None),
                alert(8, threshold=1, disabled=True), saved("private-09", " 1 "), saved("private-10", 0)]
        self.aggregate(ALERTS, rows, 6, 3)

    def test_ioc_terms_use_native_title_and_query_but_never_return_them(self):
        rows = [saved("HUNT for private indicators", 0, search="index=internal"),
                saved("another private name", "0", search="index=private threat"),
                saved("ioc", "false", search="   "), saved("outlier", None, search="index=private"),
                saved("other", False, search="index=private"), saved("threat", 1),
                saved("unusual", False, search="Indicator Of Compromise"),
                saved("watch", True, search="index=private anomaly")]
        self.aggregate(IOC, rows, 6, 3)

    def test_same_title_across_owners_can_span_pages_but_same_identity_cannot(self):
        rows = [saved("private search", False, owner="private-%03d" % i, search="hunt") for i in range(201)]
        self.aggregate(IOC, rows, 201, 201)
        rows[-1] = rows[0]
        self.refused(IOC, page(rows), page(rows, 200))
        self.refused(RETENTION, page([index(1, 10), index(1, 20)]))

    def test_changes_in_totals_order_identity_or_definition_never_get_a_stable_receipt(self):
        rows = [index(i, 0) for i in range(201)]
        self.refused(RETENTION, page(rows), page(rows + [index(201, 0)], 200))
        self.refused(RETENTION, page(rows), page(rows, 200), page(rows[:-1]))
        self.refused(RETENTION, page(rows), page(rows, 200), page(rows), page(rows[:-1] + [index(999, 0)], 200))
        a = saved("same", False, search="index=old threat")
        b = saved("same", False, owner="other", search="index=other threat")
        c = saved("same", False, search="index=new threat")
        self.refused(IOC, page([a, b]), page([b, a]))
        self.refused(IOC, page([a, b]), page([c, b]))
        self.refused(ALERTS, page([a]), page([saved("same", True)]))
        self.refused(RETENTION, page([index(1, 1)]), page([index(1, 2)]))

    def test_native_diagnostics_and_page_size_are_checked_on_both_passes(self):
        valid = page([index(0, 30)])
        valid.update(messages=[], isPartial=False, isTruncated="0")
        for diagnostics in ({"warnings": ["warning"]}, {"errors": ["error"]}, {"isPartial": "true"},
                            {"isTruncated": 1}, {"preview": None}, {"timedOut": True}):
            self.refused(RETENTION, valid, dict(valid, **diagnostics))
        for size in (True, 0, 201, "200"):
            self.refused(RETENTION, dict(valid, paging=dict(valid["paging"], perPage=size)))
        # Unrelated, continuously changing storage values are outside the measurement.
        a, b = index(0, 30), index(0, 30)
        a["content"]["currentDBSizeMB"], b["content"]["currentDBSizeMB"] = 3, 5
        request = Mock(side_effect=[dict(page([item]), paging={"total": 1, "offset": 0, "perPage": size})
                                    for item, size in ((a, 200), (b, 1))])
        self.assertTrue(settings_aggregate(request, RETENTION)[1]["stable"])

    def test_incomplete_malformed_and_failed_pages_never_expose_native_details(self):
        valid = page([index(0, 30)])
        for reply in (None, {}, dict(valid, messages=[{"text": "private native error"}]), dict(valid, partial=True),
                      dict(valid, truncated=True), dict(valid, entry=[]), dict(valid, entry={}), dict(valid, paging=None),
                      page([None]), page([{}]), page([{"name": " ", "content": {}}]), page([index(0, [])]),
                      page([index(0, float("nan"))]), TimeoutError("private error")):
            self.refused(RETENTION, reply)
        for paging in ({"total": 1}, {"offset": 0}, {"total": 1, "offset": False}, {"total": 1, "offset": 1},
                       {"total": True, "offset": 0}, {"total": -1, "offset": 0}, {"total": "1", "offset": 0}):
            self.refused(RETENTION, dict(valid, paging=paging))
        self.refused(IOC, page([saved("private", False, owner=" ")]))
        self.refused(ALERTS, page([dict(saved("private", False), acl=None)]))
        self.refused(RETENTION, valid, RuntimeError("private readback error"))
        many = [index(i, 0) for i in range(201)]
        self.refused(RETENTION, page(many), page(many))
        self.refused(RETENTION, page(many), dict(page(many, 200), entry=[]))
