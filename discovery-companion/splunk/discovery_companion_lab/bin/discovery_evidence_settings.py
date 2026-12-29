"""Caller-visible local settings. Only aggregate measurements leave this module."""

import hashlib
import json
import math
import re
import time
from decimal import Decimal, InvalidOperation

from discovery_lab import LabError


PAGE_SIZE = 200
MAX_ITEMS = 5000
RETENTION = "retention_and_searchability"
ALERTS = "alert_and_detection_posture"
IOC = "ioc_and_anomaly_signals"
_SEARCHES = "/servicesNS/-/-/saved/searches"
# Match the packs' REST scope, including the default index datatype.
_SOURCES = {
    RETENTION: ("/services/data/indexes", ("frozenTimePeriodInSecs",)),
    ALERTS: (_SEARCHES, ("disabled", "alert.track", "alert_type", "alert_threshold")),
    IOC: (_SEARCHES, ("disabled", "search")),
}
_TERMS = re.compile(r"ioc|indicator of compromise|anomal|outlier|threat|hunt")
_INCOMPLETE = ("partial", "truncated", "preview", "isPartial", "isTruncated", "isPreview",
               "isFailed", "isTimedOut", "timed_out", "timedOut", "limit_hit")


def _flag(value):
    if value in (0, 1):
        return bool(value)
    return {"1": True, "true": True, "0": False, "false": False}.get(str(value).strip().lower())


def _seconds(value):
    # Accept integral numbers without rounding a fraction up to a whole second.
    text = str(value).strip()
    if not re.fullmatch(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?", text):
        return None
    try:
        number = Decimal(text)
        if 0 <= number <= 2**53 - 1 and number == number.to_integral_value():
            return int(number)
    except InvalidOperation:
        pass
    return None


def _measure(row, check_id, title, values):
    if check_id == RETENTION:
        seconds = _seconds(values[0])
        if seconds is None:
            return
        row["min_seconds"] = min(row.get("min_seconds", seconds), seconds)
        row["max_seconds"] = max(row.get("max_seconds", seconds), seconds)
        matched = True
    elif _flag(values[0]) is True:
        # Disabled searches are checked nonmatches even if other fields are absent.
        matched = False
    elif _flag(values[0]) is not False:
        return
    elif check_id == ALERTS:
        _, tracking, kind, threshold = values
        tracked = _flag(tracking)
        if tracked is None or not isinstance(kind, str) or not kind.strip() or threshold is None:
            return
        matched = kind.strip().lower() != "always" or tracked or bool(str(threshold).strip())
    else:
        search = values[1]
        if not isinstance(search, str) or not search.strip():
            return
        matched = bool(_TERMS.search((title + " " + search).lower()))
    row["checked_count"] += 1
    row["match_count"] += int(matched)


def _page(request, path, offset, total):
    try:
        page = request(path, count=str(PAGE_SIZE), offset=str(offset), sort_key="name", sort_dir="asc")
    except Exception:
        # Discard native exception text, which may contain caller data.
        raise LabError(503, "incomplete_inventory") from None
    if (not isinstance(page, dict) or page.get("messages", []) != []
            or any(page.get(k) for k in ("warnings", "errors", "error", "error_message"))
            or any(k in page and _flag(page[k]) is not False for k in _INCOMPLETE)):
        raise LabError(503, "incomplete_inventory")
    entries, paging = page.get("entry"), page.get("paging")
    if not isinstance(entries, list) or not isinstance(paging, dict):
        raise LabError(503, "incomplete_inventory")
    count = paging.get("total")
    per_page = paging.get("perPage", PAGE_SIZE)
    if (type(count) is not int or not 0 <= count <= MAX_ITEMS or (total is not None and total != count)
            or type(paging.get("offset")) is not int or paging["offset"] != offset
            or type(per_page) is not int or per_page not in (PAGE_SIZE, len(entries))
            or len(entries) != min(PAGE_SIZE, count - offset)):
        raise LabError(503, "incomplete_inventory")
    return entries, count


def _projection(entry, fields, saved):
    if not isinstance(entry, dict) or not isinstance(entry.get("content"), dict):
        raise LabError(503, "incomplete_inventory")
    # The REST entry name is the SPL rest command's title. Private searches
    # can legitimately share the same name across applications and owners.
    key = (entry.get("name"),)
    if saved:
        acl = entry.get("acl")
        if not isinstance(acl, dict):
            raise LabError(503, "incomplete_inventory")
        key += (acl.get("app"), acl.get("owner"))
    if not all(isinstance(v, str) and v.strip() for v in key):
        raise LabError(503, "incomplete_inventory")
    values = [entry["content"].get(field) for field in fields]
    if any(v is not None and type(v) not in (str, int, bool)
           and not (type(v) is float and math.isfinite(v)) for v in values):
        raise LabError(503, "incomplete_inventory")
    return key, values


def settings_aggregate(request, check_id):
    """Read twice using the authenticated handler's GET, never a system token."""
    if not isinstance(check_id, str) or check_id not in _SOURCES:
        raise LabError(400, "invalid_request")
    path, fields = _SOURCES[check_id]
    row = {"checked_count": 0, "match_count": 0, "observed_at_epoch": int(time.time())}
    total = None
    for attempt in range(2):
        seen = set()
        digest = hashlib.sha256()
        offset = 0
        while True:
            entries, total = _page(request, path, offset, total)
            for entry in entries:
                key, values = _projection(entry, fields, check_id != RETENTION)
                if key in seen:
                    raise LabError(503, "incomplete_inventory")
                seen.add(key)
                # Compare ordered identities and actual filter inputs, even when
                # two different settings would yield the same aggregate. Ignore
                # volatile unrelated fields such as current index byte counts.
                digest.update(json.dumps([key, values]).encode())
                if attempt == 0:
                    _measure(row, check_id, key[0], values)
            offset += len(entries)
            if offset == total:
                break
        if attempt == 0:
            expected = digest.digest()
        elif digest.digest() != expected:
            raise LabError(503, "incomplete_inventory")
    row["inspected_count"] = total
    proof = {"total": total, "pages": max(1, math.ceil(total / PAGE_SIZE)), "page_size": PAGE_SIZE, "stable": True}
    return row, proof
