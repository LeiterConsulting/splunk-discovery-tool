"""Read a saved discovery window without mixing event counts and metric points."""
from collections import Counter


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
        if not legacy_untyped(report):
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
