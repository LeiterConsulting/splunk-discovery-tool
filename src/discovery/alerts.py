"""One definition for caller-visible alert candidates across Splunk MCP versions."""

POLICY = "saved-search-alerts-v1"
SIGNALS = ("tracked", "condition", "threshold")
FIELDS = {*SIGNALS, "scheduled"}


def valid_flags(flags):
    return isinstance(flags, dict) and flags.keys() == FIELDS and all(type(v) is bool for v in flags.values())


def is_candidate(flags):
    # Scheduled reports and action names alone do not establish alert configuration.
    return any(flags[key] for key in SIGNALS)


def summary(graph):
    """Only quote measured counts, including zero, from a complete normalized inventory."""
    if not isinstance(graph, dict) or not isinstance(graph.get("sources"), dict):
        return None
    sources = graph["sources"]
    source, searches = sources.get("alerts", {}), sources.get("saved_searches", {})
    objects = graph.get("objects")
    if (not isinstance(source, dict) or not isinstance(searches, dict) or not isinstance(objects, list)
            or source.get("policy") != POLICY or source.get("status") != "ok" or searches.get("status") != "ok"
            or not source.get("identity_scope") or source["identity_scope"] != searches.get("identity_scope")):
        return None
    rows = [o for o in objects if isinstance(o, dict) and o.get("kind") == "alerts"]
    parents = sum(isinstance(o, dict) and o.get("kind") == "saved_searches" for o in objects)
    if (parents != searches.get("verified") or len(rows) > parents or len(rows) != source.get("verified") or any(
            not valid_flags(o.get("alert_flags")) or not is_candidate(o["alert_flags"])
            or type(o.get("disabled")) is not bool for o in rows)):
        return None
    return {"total": len(rows), "enabled": sum(not o["disabled"] for o in rows),
            "disabled": sum(o["disabled"] for o in rows),
            "scheduled": sum(o["alert_flags"]["scheduled"] for o in rows),
            "enabled_scheduled": sum(not o["disabled"] and o["alert_flags"]["scheduled"] for o in rows)}


def describe(counts):
    if counts is None:
        return "Alert coverage is unverified. Gateway listings may differ by scope and filter."
    label = "candidate" if counts["total"] == 1 else "candidates"
    return (f"{counts['total']} alert {label} among caller-visible saved searches. "
            f"{counts['enabled']} enabled, {counts['disabled']} disabled, {counts['scheduled']} scheduled, "
            f"{counts['enabled_scheduled']} both enabled and scheduled. "
            "These settings do not establish whether an alert fired.")
