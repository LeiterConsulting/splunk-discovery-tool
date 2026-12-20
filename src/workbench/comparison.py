"""Compare visible relationships in two retained reports. Never pair objects by name."""
import re
from collections import Counter

from fastapi import HTTPException

from discovery import alerts
from discovery_dependencies import COMPARISON_KINDS
from .environment import MAX_OBJECTS, environment, relationships


def _key(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)


def _identity(graph, kind):
    source = graph.get("sources", {}).get(kind, {})
    scope = source.get("identity_scope")
    if source.get("status") != "ok" or not _key(scope):
        return None
    ids = [o.get("object_id") for o in graph["objects"] if o["kind"] == kind]
    if len(ids) == source.get("verified") and all(map(_key, ids)) and len(set(ids)) == len(ids):
        return scope
    return None


def _selected(graph, kinds, app, index):
    rows, limited = relationships(graph)
    selected = {}
    skipped = 0
    for obj, row in zip(graph["objects"], rows, strict=True):
        if app and row["app"] != app:
            continue
        if index and index not in row["direct"] and index not in row["via"]:
            continue
        if obj["kind"] not in kinds:
            skipped += 1
            continue
        # Compare the visible relationship, not bytes of hidden definitions.
        if index:
            row["direct"] = [index] if index in row["direct"] else []
            row["via"] = {index: row["via"][index]} if index in row["via"] else {}
        row["inspection"] = (obj["inspected"], obj.get("inspection") if not obj["inspected"] else None,
                             obj.get("reason"), "bindings" in obj,
                             "unverified" in obj.get("bindings", {}).values())
        selected[obj["kind"], obj["object_id"]] = row
    return selected, skipped, limited


def compare(directory, earlier, latest, app="", index=""):
    snapshots = {earlier: None, latest: None}
    history = environment(directory, comparison=snapshots)["history"]
    if (not history or history[0]["snapshot"] != latest
            or earlier not in {item["snapshot"] for item in history[1:]}):
        raise HTTPException(409, "Reports changed or are unavailable. Reload evidence and select a retained report.")
    before, after = snapshots[earlier], snapshots[latest]
    return compare_graphs(before, after, app, index)


def compare_graphs(before, after, app="", index=""):
    """Compare two already authorized dependency snapshots using verified identities."""
    unavailable = "These reports lack matching Companion identities. Collect two reports on the same connection and account."
    try:
        if any(not isinstance(g, dict) or len(g["objects"]) > MAX_OBJECTS for g in (before, after)):
            raise HTTPException(409, unavailable)
        kinds = [k for k in COMPARISON_KINDS if _identity(before, k) and _identity(before, k) == _identity(after, k)]
        # A switch from gateway-specific listings to normalized candidates
        # does not establish an addition, removal or configuration change.
        different_alert_basis = (alerts.summary(before) is None) != (alerts.summary(after) is None)
        if different_alert_basis and "alerts" in kinds:
            kinds.remove("alerts")
        if not kinds:
            raise HTTPException(409, unavailable)
        previous, omitted_before, limit_before = _selected(before, kinds, app, index)
        current, omitted_after, limit_after = _selected(after, kinds, app, index)
    except (KeyError, AttributeError, TypeError, ValueError, RecursionError):
        raise HTTPException(409, "Dependency evidence is unreadable. Reload evidence and choose another report.") from None
    counts = Counter()
    items = []
    for key in sorted(previous.keys() | current.keys()):
        old, new = previous.get(key), current.get(key)
        row = old or new
        if not old:
            state = "latest_only"
        elif not new:
            state = "earlier_only"
        elif old == new:
            counts["same"] += 1
            continue
        else:
            if (old["app"], old["name"]) != (new["app"], new["name"]):
                raise HTTPException(409, "Conflicting object identities. Collect fresh reports.")
            # A richer extractor can expose a query or explain a previous
            # gap without a native edit. Keep those transitions separate.
            state = ("coverage" if old["inspection"] != new["inspection"]
                     and old["disabled"] == new["disabled"] else "changed")
        counts[state] += 1
        fields = [field for field in ("direct", "via", "disabled", "sources", "gaps", "alert_flags")
                  if old and new and old.get(field) != new.get(field)]
        items.append({"app": row["app"], "kind": row["kind"], "name": row["name"], "state": state, "fields": fields})
    items.sort(key=lambda item: (item["app"], item["kind"], item["name"]))
    return {"kinds": kinds, "counts": counts, "items": items, "limited": limit_before or limit_after,
            "omitted": [omitted_before, omitted_after], "different_alert_basis": different_alert_basis}
