"""MIT example. Translate trusted Splunk capability checks into tasks, using only the standard library.

The caller owns authentication, schema checks and execution. Catalog text never becomes
an instruction. Run this file directly to compare two synthetic Splunk connections.
"""
import json
import re


TASKS = {
    "query": "Run bounded SPL",
    "freshness": "Check index freshness with Companion",
    "dashboard": "Plan an editable dashboard with Constellation",
    "inspect": "Inspect a dashboard source before creating it",
    "dependencies": "Collect object dependencies during discovery",
}
LABELS = {
    "ready": "Ready for review", "listed": "Tools listed", "missing": "Tools missing",
    "off": "Off in Discovery", "incompatible": "Schema mismatch", "probe": "Test mode only",
    "blocked": "Access or setup required", "unknown": "Unverified",
    "absent": "Not installed in Discovery",
}


def requested(question):
    """Recognize a narrow set of questions so real investigation requests retain their route."""
    message = " ".join(question.casefold().strip(" .?!").split())
    return bool(re.fullmatch(
        r"(?:what can (?:you|i|we|the agent) do (?:here|(?:on|with|using|in) (?:this|the active|my) "
        r"(?:splunk |mcp )?(?:connection|server|instance))"
        r"|(?:what|which) (?:agent |mcp |splunk )?(?:skills|capabilities|tools) "
        r"(?:do (?:you|i|we) have|are (?:enabled|available)|does this (?:connection|server) (?:add|provide|support))"
        r"(?: here| on this (?:splunk |mcp )?connection)?"
        r"|show (?:my |your |me (?:your )?)?(?:mcp |splunk |agent )?(?:skills|capabilities))", message
    ))


def project(report, *, authoring=None):
    """Allowlist local decisions. Unknown checks never count as missing tools or verified access."""
    result = dict.fromkeys(TASKS, "unknown")
    if report.get("state") != "checked" or not report.get("principal"):
        return result
    core = report.get("core") or {}
    missing = core.get("missing")
    if isinstance(missing, list) and core.get("state") in ("listed", "missing"):
        result["query"] = "missing" if "splunk_run_query" in missing else "listed"
    for key, name in (("freshness", "companion"), ("dashboard", "constellation")):
        data = report.get(name) or {}
        state = data.get("state")
        if key == "freshness" and data.get("installed") is False:
            result[key] = "absent"
        elif data.get("enabled") is False:
            result[key] = "off"
        elif state in ("missing", "incompatible"):
            result[key] = state
        elif data.get("enabled") is True:
            if key == "dashboard" and state == "listed":
                result[key] = "listed" if authoring is None else "ready" if authoring else "blocked"
            elif key == "freshness" and state in {"ready", "probe"}:
                result[key] = state
            elif state in {"off", "no_indexes", "denied"}:
                result[key] = "blocked"
    dependencies = (report.get("companion") or {}).get("dependencies_listed")
    if isinstance(dependencies, bool):
        result["dependencies"] = "listed" if dependencies else "missing"
    view = report.get("constellation") or {}
    if result["dashboard"] in ("ready", "listed"):
        if view.get("inspect") is True:
            result["inspect"] = result["dashboard"]
        elif view.get("inspect") is False:
            result["inspect"] = "missing"
    else:
        result["inspect"] = result["dashboard"]
    return result


def _freshness_tools(report):
    data = report.get("companion") or {}
    if data.get("state") == "missing":
        if data.get("total") == 5 and len(data.get("missing") or []) == 5:
            return "None of the five Index Freshness tools are listed in Splunk."
        return "Some required Index Freshness tools are missing from this connection."
    if data.get("state") == "incompatible":
        return "The Index Freshness tools have incompatible schemas."
    if data.get("state") in {"ready", "probe", "no_indexes", "listed", "off", "denied"}:
        return "Splunk lists the Index Freshness tools."
    return "I couldn’t verify the Index Freshness tools in Splunk."


def _label(key, state, report):
    if key == "freshness" and state in {"off", "absent"}:
        return LABELS[state] + " · " + _freshness_tools(report)
    return LABELS[state]


def compare(current, candidate):
    """Compare saved profiles without merging their tools, reports or identities."""
    before, after = project(current), project(candidate)
    tasks = []
    for key, title in TASKS.items():
        left, right = _label(key, before[key], current), _label(key, after[key], candidate)
        change = "unknown" if "unknown" in (before[key], after[key]) else "same" if left == right else "different"
        tasks.append({"task": title, "current": left, "candidate": right, "change": change})
    return tasks


def explain(report, *, authoring=None):
    state = project(report, authoring=authoring)
    lines = ["**What I can do on this Splunk connection**",
             "I can compare two saved reports here and show the evidence behind a change."]
    if report.get("state") != "checked" or not report.get("principal"):
        lines.append("I couldn’t verify the current Splunk connection and caller. Check the saved connection in Settings and try again. Live capabilities are unknown.")
    else:
        if state["query"] == "listed":
            lines.append("**Search** · The search tool is listed. Try asking “Which indexes reported events in the last hour?” I’ll use this connection’s access.")
        else:
            lines.append("**Search** · I couldn’t confirm a search tool. I can still help draft SPL to review in Splunk Web.")
        if state["dashboard"] == "ready":
            detail = ("I can inspect the source first. " if state["inspect"] == "ready" else "")
            lines.append("**Constellation** · I can prepare an editable dashboard. " + detail +
                         "Try “Create a four-panel dashboard from this search.” You review the outline first. Only choosing **Create Dashboard** submits it.")
        else:
            lines.append(f"**Constellation** · {LABELS[state['dashboard']]}. Check the optional Constellation app, MCP registration and authoring access. "
                         "I can still draft panel SPL. Try “Suggest four SPL searches for an ingest dashboard without creating it.”")
        if state["dependencies"] == "listed":
            lines.append("**Object dependencies** · Splunk lists the Companion tool for tracing references in dashboards, macros and data models during discovery.")
        if state["freshness"] == "ready":
            lines.append("**Companion** · Open Index Freshness to check an eligible event index with a bounded search. You can return to its progress after a reload.")
        elif state["freshness"] in {"off", "absent"}:
            lines.append("**Index Freshness** · " + LABELS[state["freshness"]] + ". " + _freshness_tools(report) +
                         " You can still examine the activity recorded in a saved report.")
        else:
            lines.append(f"**Index Freshness** · {LABELS[state['freshness']]}. You can still examine the activity recorded in a saved report.")
    lines.append("This check uses only this connection. It runs no event search and creates no dashboard. Switching connections changes the available tools, reports and Knowledge Base.")
    return "\n\n".join(lines)


if __name__ == "__main__":
    base = {"state":"checked", "principal":"example", "core":{"state":"listed", "missing":[]},
            "companion":{"enabled":True, "state":"ready", "dependencies_listed":True},
            "constellation":{"enabled":True, "state":"missing"}}
    extended = {**base, "constellation":{"enabled":True, "state":"listed", "inspect":True}}
    print(json.dumps(compare(base, extended), indent=2))
