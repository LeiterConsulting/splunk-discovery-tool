"""Read a saved discovery window without mixing event counts and metric points."""
from collections import Counter


def nonnegative_count(value):
    return value if type(value) is int and value >= 0 else None


def legacy_untyped(report):
    """Older inventories assumed missing datatypes meant events, even for metrics."""
    if "index_types" in report.get("discovered_inventory", {}):
        return False
    return any(row.get("kind") == "index" and not row.get("data", {}).get("datatype")
               for row in report.get("finding_ledger", []))


def activity(report):
    steps = report.get("discovery_step_status", {})
    metrics = report.get("discovery_metrics", {})
    inventory = report.get("discovered_inventory", {})
    types = inventory.get("index_types")
    disabled = set(inventory.get("disabled_indexes", []))
    samples = {r["data"]["analytics_id"]: r["data"].get("data", {}) for r in report.get("finding_ledger", [])
               if r.get("data", {}).get("analytics_id") in ("recent_index_activity", "recent_metric_activity")}

    def measured(key, summary):
        status = steps.get("analytics:" + key, {})
        counts = samples.get(key, {})
        return (summary.get("status") == "measured" and status.get("status") == "ok"
                and not status.get("truncated") and not counts.get("truncated")
                and all(summary.get(k) == counts.get(k) for k in ("earliest_time", "latest_time")))

    freshness = metrics.get("freshness", {})
    complete = measured("recent_index_activity", freshness)
    values = {}
    if complete:
        # As in event_counts, stale membership alone cannot prove a typed zero.
        # This includes older snapshots without any individual index ledger rows.
        if not inventory_untyped(report):
            for key, label in (("stale_indexes", "quiet"), ("empty_indexes", "empty")):
                values.update({i: {"state": label, "events": 0} for i in freshness.get(key, [])})
        else:
            complete = False
        for name, events in samples.get("recent_index_activity", {}).get("recent_event_counts", {}).items():
            if type(events) is int and events > 0:
                values[name] = {"state": "active", "events": events}
    if types is not None:
        values = {n: v for n, v in values.items() if types.get(n) == "event" and n not in disabled}
        metric = metrics.get("metric_activity", {})
        points = samples.get("recent_metric_activity", {}).get("recent_metric_points", {})
        expected = {n for n, t in types.items() if t == "metric" and n not in disabled}
        verified = (measured("recent_metric_activity", metric) and isinstance(points, dict)
                    and expected == points.keys() and len(expected) == metric.get("checked_indexes")
                    and all(metric.get(k) == freshness.get(k) for k in ("earliest_time", "latest_time"))
                    and all(type(v) is int and v >= 0 for v in points.values()))
        for name in sorted(expected):
            count = points[name] if verified else None
            state = "metric_unknown" if count is None else "metric_active" if count else "metric_no_points"
            values[name] = {"state": state, "points": count}
    bounds = {k: freshness[k] for k in ("earliest_time", "latest_time")
              if k in freshness and str(freshness[k]).isascii() and str(freshness[k]).isdecimal()
              and len(str(freshness[k])) <= 10}
    return {"measured": complete, "indexes": values, "totals": dict(Counter(v["state"] for v in values.values())),
            **bounds}


def inventory_untyped(bp):
    return not isinstance(bp.get("discovered_inventory", {}).get("index_types"), dict)


def event_window(sample):
    """Old reports may omit both bounds. A partial or malformed window is invalid."""
    if not any(k in sample for k in ("earliest_time", "latest_time")):
        return None
    bounds = [str(sample.get(key, "")) for key in ("earliest_time", "latest_time")]
    if (all(s.isascii() and s.isdecimal() and len(s) <= 10 for s in bounds)
            and int(bounds[1]) - int(bounds[0]) == 86400):
        return list(map(int, bounds))
    raise ValueError("Incompatible activity window")


def metric_points(bp):
    """Independently checked metric measurements for the same bounded window. Never events."""
    try:
        metrics = bp["discovery_metrics"]
        sample = metrics["metric_activity"]
        key = "analytics:recent_metric_activity"
        if (not event_window(sample) or bp["discovery_step_status"][key]["truncated"] is not False
                or metrics.get("truncated", {}).get(key)
                or sum(item.get("data", {}).get("analytics_id") == "recent_metric_activity"
                       for item in bp["finding_ledger"]) != 1):
            return {}
        rows = activity(bp)["indexes"]
        points = {k: v["points"] for k, v in rows.items() if v.get("points") is not None}
        if (len(points) == nonnegative_count(sample["checked_indexes"])
                and sum(p > 0 for p in points.values()) == nonnegative_count(sample["active_indexes"])
                and sorted(points) == sorted(sample["indexes"])):
            return points
    except (AttributeError, KeyError, TypeError, ValueError):
        pass
    return {}


def event_counts(bp, checked, active, *, records=None):
    """Only infer transitions from complete, disjoint sets of named outcomes."""
    metrics = bp["discovery_metrics"]
    freshness = metrics["freshness"]
    steps = bp.get("discovery_step_status", {})
    key = "analytics:recent_index_activity"
    status = steps.get(key, {})
    if (status.get("status") != "ok" or status.get("truncated") is not False
            or metrics.get("truncated", {}).get(key)):
        return None
    samples = [item["data"].get("data") for item in bp.get("finding_ledger", [])
               if item.get("data", {}).get("analytics_id") == "recent_index_activity"]
    if len(samples) != 1 or nonnegative_count(samples[0].get("checked_indexes")) != checked:
        return None
    raw = samples[0].get("recent_event_counts")
    if not isinstance(raw, dict) or any(nonnegative_count(value) is None for value in raw.values()):
        return None
    silent = freshness.get("stale_indexes", [])
    empty = freshness.get("empty_indexes", [])
    if not isinstance(silent, list) or not isinstance(empty, list) or len(silent) + len(empty) != checked - active:
        return None
    sample = samples[0]
    for key, expected in (("stale_indexes", silent), ("empty_indexes", empty),
                          ("indexes_without_recent_events", silent + empty)):
        if key in sample and (not isinstance(sample[key], list) or sorted(sample[key]) != sorted(expected)):
            return None
    if any(not isinstance(k, str) or not k or len(k) > 256 for k in [*raw, *silent, *empty]):
        return None
    if (set(raw).intersection(silent + empty) or any(v == 0 for v in raw.values())
            or len(raw) != active or len(set(silent + empty)) != checked - active):
        return None
    # Keep only the fields that witnessed each outcome. Do not pass arbitrary
    # ledger properties to the browser, even under an authorized report scope.
    fields = {name: {"recent_event_counts": {name: value}} for name, value in raw.items()}
    for field_name, names in (("stale_indexes", silent), ("empty_indexes", empty)):
        for name in names:
            fields[name] = {key: [name] for key in (field_name, "indexes_without_recent_events") if key in sample}
            if field_name not in sample:
                fields[name]["freshness." + field_name] = [name]
    if inventory_untyped(bp):
        # The legacy ledger can establish reported membership, never a typed zero.
        if (sample.get("truncated") or "indexes_without_recent_events" not in sample
                or any(freshness.get(key) != sample.get(key) for key in ("earliest_time", "latest_time"))):
            return None
        values = {**raw, **dict.fromkeys(silent + empty)}
    else:
        result = activity(bp)
        rows = {n: row for n, row in result["indexes"].items() if "events" in row}
        if (not result["measured"] or len(rows) != checked or result["totals"].get("active", 0) != active
                or not all(isinstance(k, str) and k and type(v["events"]) is int for k, v in rows.items())):
            return None
        values = {k: v["events"] for k, v in rows.items()}
    if records is not None:
        records.update(fields)
    return values
