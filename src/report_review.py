"""Bounded, cited operational checks on one saved report. No provider or live calls."""
from collections import Counter
import re

from discovery.alerts import describe, summary
from discovery.index_activity import activity
from workbench.environment import MAX_OBJECTS, relationships


def index_references(snapshot, index: str) -> dict:
    """Static matches from this exact blueprint. Never infer execution or absence of use."""
    result = {"timestamp": snapshot.timestamp, "file": snapshot.filename, "index": index,
              "state": "unavailable", "matches": [], "omitted": 0}
    graph = snapshot.blueprint.get("object_dependencies")
    if not isinstance(graph, dict) or not isinstance(graph.get("objects"), list):
        return result
    if len(graph["objects"]) > MAX_OBJECTS:
        return result
    try:
        rows, limited = relationships(graph)
        partial = snapshot.partial or limited or any(row["gaps"] for row in rows)
        matches = []
        for position, row in enumerate(rows):
            if index not in row["direct"] and index not in row["via"]:
                continue
            if not all(isinstance(row[key], str) and len(row[key]) <= 512 for key in ("kind", "app", "name")):
                return result
            matches.append({"kind": row["kind"], "app": row["app"], "name": row["name"],
                            "position": position, "via": row["via"].get(index), "disabled": row["disabled"] is True,
                            "gaps": len(row["gaps"])})
    except (KeyError, ValueError, TypeError, AttributeError, RecursionError):
        return result
    return {**result, "state": "partial" if partial or len(matches) > 100 else "observed",
            "matches": matches[:100], "omitted": max(0, len(matches) - 100)}


def named_indexes(question, available):
    """Prefer a named subject over stray words that happen to be index names."""
    tokens = set(re.findall(r"[\w.-]+", question.rstrip(".?!")))
    explicit = set(re.findall(r"(?i:\bindex(?:\s*=\s*|\s+))[\"'`]?([\w.-]+)", question))
    explicit.update(re.findall(r"([\w.-]+)\s+(?i:index)\b", question))
    explicit.update(re.findall(r"`([\w.-]+)`", question))
    names = set(available)
    selected = {name.rstrip(".") for name in explicit} & names
    if selected:
        return selected
    hits = names & tokens
    distinctive = {name for name in hits if "_" in name or "-" in name}
    return distinctive or (hits if len(hits) == 1 else set())


def dependency_question(question):
    return re.search(r"\b(?:depend\w*|consum\w*|uses|who (?:may |might )?use|used by|in use|referenc\w*|retir\w*|decommission\w*|remov\w*|dashboards?|impact\w*)\b", question, re.I)


def reference_summary(snapshot, name):
    refs = index_references(snapshot, name)
    if refs["state"] == "unavailable":
        return f"Static dependencies for {_label(name)} are unavailable."
    matches = refs["matches"]
    examples = ", ".join(_label(m["app"] + "/" + m["name"]) for m in matches[:3])
    return (f"{_label(name)} · {len(matches) + refs['omitted']} static matches · {refs['state']} coverage. "
            + (f"Examples include {examples}. " if examples else "")
            + "Static definitions cannot establish execution, owners or absence of consumers.")


def _topic(question):
    q = question.lower()
    if re.search(r"\bindex(?:es)?\b", q) and re.search(r"\b(?:retir\w*|decommission\w*|remov\w*|delet\w*)\b", q):
        return "retire"
    if re.search(r"\bdashboards?\b", q) and re.search(r"\b(?:quiet|inactive|stale|silent|empty|no (?:events|data))\b", q):
        return "views"
    if re.search(r"\balerts?\b", q) and re.search(r"\b(?:ineffective|broken|ineffectual|not working|at risk|failing)\b", q):
        return "alerts"
    if re.search(r"\b(?:apps?|applications?)\b", q) and re.search(r"\b(?:risk|riskiest|risks|exposure)\b", q):
        return "apps"
    if re.search(r"\b(?:investigate|check|review|fix|look at) first\b", q):
        return "triage"
    if re.search(r"\b(?:(?:what|which) (?:conclusions?|claims?) (?:cannot|can we not|can['’]t)|"
                 r"what (?:can we not|can['’]t we) (?:infer|conclude|tell|determine))\b", q):
        return "limits"
    return None


def _label(value):
    text = str(value)
    return f"`{text}`" if re.fullmatch(r"[\w .:()/@-]{1,120}", text) else "(see Investigate)"


def _examples(rows, indexes):
    examples = []
    # Include an indirect example when both kinds of evidence are available.
    ordered = sorted(rows, key=lambda r: (r["app"], r["name"]))
    direct = [r for r in ordered if indexes.intersection(r["direct"])]
    indirect = [r for r in ordered if not indexes.intersection(r["direct"])]
    for row in (direct[:1] + indirect[:1] + direct[1:] + indirect[1:])[:3]:
        hits = sorted(indexes.intersection(row["direct"]) or indexes.intersection(row["via"]))
        name = hits[0]
        path = "direct" if name in row["direct"] else "inferred"
        via = (" via " + _label(row["via"][name])) if path == "inferred" else ""
        examples.append(f"{_label(row['app'])} / {_label(row['name'])}{via} → {_label(name)} ({path})")
    return (" Examples include " + ", ".join(examples) + ".") if examples else ""


def review(bp, question):
    topic = _topic(question)
    if not topic:
        return None
    graph = bp.get("object_dependencies")
    if not isinstance(graph, dict) or not isinstance(graph.get("objects"), list):
        return [("object_dependencies", "Dependency evidence is unavailable. Collect a new report before assessing impact.")]
    try:
        rows, limited = relationships(graph)
        sample = activity(bp)
        freshness = bp.get("discovery_metrics", {}).get("freshness", {})
        event_count = sum("events" in value for value in sample["indexes"].values())
        if (freshness.get("checked_indexes") != event_count
                or freshness.get("active_indexes") != sample["totals"].get("active", 0)
                or int(sample.get("latest_time", 0)) <= int(sample.get("earliest_time", 0))):
            sample["measured"] = False
        return _evidence(topic, graph, rows, limited, sample)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError):
        return [("object_dependencies", "This report has incomplete evidence. Collect a new report before assessing impact.")]


def _evidence(topic, graph, rows, limited, sample):
    result = []
    views = [r for r in rows if r["kind"] == "views"]
    sources = graph.get("sources", {})

    def verified(kind):
        source = sources.get(kind, {})
        return (source.get("status") == "ok" and source.get("identity_scope")
                and source.get("verified") == sum(r["kind"] == kind for r in rows))

    if topic == "apps":
        result.append(("object_dependencies · views",
                       "Operational risk cannot be ranked from static definitions. Business impact and execution history are missing."))
        if verified("views"):
            gaps = Counter(v["app"] for v in views if v["gaps"] and v["app"] != "(unassigned)")
            top = ", ".join(f"{_label(name)} ({count})" for name, count in gaps.most_common(3))
            if top:
                result.append(("object_dependencies · views with gaps",
                               f"Start by checking apps with the most views containing unresolved references or inspection gaps. "
                               f"The largest counts are {top}. Confirm ownership and criticality before assigning priority."))
    elif topic == "limits":
        result.append(("object_dependencies · scope",
                       "This snapshot cannot prove safe retirement, current activity, business impact or successful alert delivery. "
                       "Verify ownership, execution history and a representative time window in Splunk."))
    else:
        measured = sample["measured"] and "earliest_time" in sample and "latest_time" in sample
        checked = {name for name, data in sample["indexes"].items() if "events" in data}
        quiet = {name for name in checked if sample["indexes"][name]["state"] == "quiet"}
        empty = {name for name in checked if sample["indexes"][name]["state"] == "empty"}
        if topic == "retire":
            result.append(("discovery_metrics · scope",
                           "No index is cleared for retirement by this snapshot. Check retention requirements, historical usage, "
                           "ingestion cadence and owner approval before any change."))
        counts = summary(graph) if topic == "alerts" else None
        if topic == "alerts":
            result.append(("object_dependencies · alert coverage", describe(counts)))
        if not measured or not checked:
            result.append(("discovery_metrics · freshness", "Event activity is unverified. Repeat a bounded activity check."))
        else:
            result.append(("discovery_metrics · freshness",
                           f"Of {len(checked)} event indexes checked in the saved window, {len(quiet)} were quiet "
                           f"and {len(empty)} were empty. Metric points are measured separately." +
                           ((" Quiet examples include " + ", ".join(_label(k) for k in sorted(quiet)[:3]) + ".")
                            if topic in ("retire", "triage") and quiet else "")))
            kind = topic if topic in ("alerts", "views") else "saved_searches"
            targets = quiet if kind == "saved_searches" else quiet | empty
            if not verified(kind) or (kind == "alerts" and counts is None):
                result.append(("object_dependencies", "The object inventory is unverified. Check caller access and rerun Discovery."))
            else:
                hits = [r for r in rows if r["kind"] == kind and (kind == "views" or r["disabled"] is False)
                        and targets.intersection(r["direct"] + list(r["via"]))]
                label = {"saved_searches": "enabled saved searches linked to quiet indexes",
                         "views": "dashboard definitions linked to quiet or empty indexes",
                         "alerts": "enabled alert candidates linked to quiet or empty indexes"}[kind]
                action = {"views": "Check live panel results and the dashboard time picker.",
                          "alerts": "Check trigger conditions, scheduler history and delivery logs before judging effectiveness.",
                          "saved_searches": ("Start with the linked searches. Check recent dispatches and expected feed cadence."
                                             if hits else "Check feed cadence and unresolved dependencies before excluding consumers.")}[kind]
                result.append(("object_dependencies · " + kind,
                               f"Visible matches · {len(hits)} {label}." + _examples(hits, targets) + " " + action))
    scope = "Traversal was limited. " if limited else ""
    if verified("views"):
        scope += f"{sum(bool(v['gaps']) for v in views)} of {len(views)} views have evidence gaps. "
    result.append(("object_dependencies · limits", scope + "Static references cannot establish execution or exclude other consumers."))
    return result
