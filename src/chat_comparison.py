"""Two registered discovery blueprints, ordered by run time. No latest-run lookup or external calls."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from fastapi import HTTPException

from capabilities.tools.dashboard_service import dashboard_chat_intent
from chat_reports import DASHBOARD_GUIDANCE, SECTIONS, TOTALS, Snapshot
from workbench.comparison import compare_graphs
from workbench.environment import MAX_OBJECTS, relationships
from discovery import alerts
from discovery.index_activity import activity


def requests_pair(question: str) -> bool:
    """Never silently choose a second run for an explicit historical comparison."""
    return bool(re.search(
        r"\b(?:compare|contrast|differences? between|changed between)\b.{0,70}\b(?:reports|runs|discoveries|snapshots|blueprints)\b"
        r"|\bcompare\b.{0,45}\b(?:report|run|discovery|snapshot)\b.{0,35}\b(?:with|against|to|vs)\b",
        question, re.I,
    ))


def _count(value):
    return value if type(value) is int and value >= 0 else None


def _display(value):
    return str(value) if value is not None else "unknown"


def _names(values):
    # Index names are report data, never Markdown or instructions.
    safe = [name for name in sorted(values) if re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", name)]
    return ", ".join(f"`{name}`" for name in safe[:5]) or "names unavailable"


def _untyped(bp):
    return not isinstance(bp.get("discovered_inventory", {}).get("index_types"), dict)


def _indexes(bp, checked, active, *, records=None):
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
    if len(samples) != 1 or _count(samples[0].get("checked_indexes")) != checked:
        return None
    raw = samples[0].get("recent_event_counts")
    if not isinstance(raw, dict) or any(_count(value) is None for value in raw.values()):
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
    if _untyped(bp):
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


@dataclass
class Run:
    report: Snapshot
    facts: list[str] = field(default_factory=list, init=False)
    counts: dict[str, int | None] | None = field(default=None, init=False)
    records: dict = field(default_factory=dict, init=False)
    untyped: bool = field(default=False, init=False)
    window: list[int] | None = field(default=None, init=False)
    inventory_limited: bool = field(default=False, init=False)

    def __post_init__(self):
        bp = self.report.blueprint
        overview = bp["overview"]
        score = bp.get("readiness_score")
        self.score = _count(score if score is not None else overview.get("readiness_score"))
        self.inventory = _count(overview.get("total_indexes"))
        self.facts.append(f"Readiness {_display(self.score)} · indexes {_display(self.inventory)}")
        self.coverage = "activity measurement unavailable"
        steps = bp.get("discovery_step_status") or {}
        metrics = bp.get("discovery_metrics") or {}
        try:
            inventory = steps.get("indexes", {})
            if (inventory.get("status") != "ok" or inventory.get("truncated") is not False
                    or metrics.get("truncated", {}).get("indexes")):
                self.inventory_limited = True
                self.facts.append("Full inventory coverage unverified")
            measured = metrics.get("freshness", {})
            n = _count(measured.get("checked_indexes"))
            a = _count(measured.get("active_indexes"))
            self.untyped = _untyped(bp)
            if measured.get("status") == "measured" and n and a is not None and a <= n:
                self.coverage = f"{a} of {n} active ({a / n:.2%})"
                if self.untyped:
                    self.coverage += " as reported"
                self.counts = _indexes(bp, n, a, records=self.records)
                if self.counts is not None and ("earliest_time" in measured or "latest_time" in measured):
                    bounds = [str(measured.get(key, "")) for key in ("earliest_time", "latest_time")]
                    if all(re.fullmatch(r"[0-9]{1,10}", t) for t in bounds) and int(bounds[1]) - int(bounds[0]) == 86400:
                        self.window = list(map(int, bounds))
                    else:
                        self.counts = None
                        self.coverage = "incompatible activity window"
        except (AttributeError, KeyError, TypeError, ValueError):
            # Older reports and partial collection can lack the per-index ledger.
            self.counts = None
            self.inventory_limited = True
        self.facts.append(f"24-hour activity · {self.coverage}")
        if self.counts is None:
            self.facts.append("Incomplete index identities or measurement")
        if self.report.partial:
            self.facts.append("Partial object definition coverage")

    def chunk(self, number):
        return {"source": self.report.filename, "source_type": "discovery_artifact",
                "why": [f"[{number}] {self.report.label}"],
                "snippet": "\n".join(self.facts)}


def index_references(snapshot: Snapshot, index: str) -> dict:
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


def activity_record(snapshot: Snapshot, index: str) -> dict:
    """One authorized ledger observation, without exposing the rest of the blueprint."""
    run = Run(snapshot)
    record = run.records.get(index) if run.counts is not None else None
    return {
        "timestamp": snapshot.timestamp, "file": snapshot.filename,
        "index": index, "window": run.window, "untyped": run.untyped,
        "state": "incomplete" if run.counts is None else "present" if record else "not_checked",
        "fields": record,
        "count": run.counts.get(index) if record else None,
    }


def activity_evidence(first: Snapshot, second: Snapshot) -> dict:
    """Project the two saved ledgers only. Missing rows have no event count."""
    old, new = [Run(s) for s in sorted((first, second), key=lambda s: s.timestamp)]

    def source(run):
        volume = run.report.blueprint["overview"].get("data_volume_24h_mb")
        return {
            "timestamp": run.report.timestamp, "file": run.report.filename,
            "inventory": run.inventory, "readiness": run.score,
            "volume_mb": volume if type(volume) in (float, int) and 0 <= volume < float("inf") else None,
            "coverage": run.coverage, "complete": run.counts is not None,
            "window": run.window, "untyped": run.untyped,
        }

    result = {"sources": [source(old), source(new)], "rows": [], "shared": None}
    a, b = old.counts, new.counts
    if a is None or b is None:
        return result
    common = a.keys() & b.keys()
    result["shared"] = {
        "checked": len(common),
        "active": [sum(bool(values[k]) for k in common) for values in (a, b)],
        "only": [len(values) - len(common) for values in (a, b)],
    }
    for name in sorted(a.keys() | b.keys()):
        left, right = a.get(name), b.get(name)
        if name not in a:
            state = "later_only"
        elif name not in b:
            state = "earlier_only"
        elif left and not right:
            state = "events_earlier"
        elif right and not left:
            state = "events_later"
        elif left and right and left != right:
            state = "volume"
        else:
            state = "same"
        result["rows"].append({"name": name, "earlier": left, "later": right, "state": state,
                               "records": [old.records.get(name), new.records.get(name)]})
    return result


def _observed(value):
    return "none reported" if value is None else f"{value:,} events"


def _matched(old, new, question):
    a, b = old.counts, new.counts
    if a is None or b is None:
        return ["Per-index evidence is incomplete. The reports cannot establish which indexes changed activity."]
    common = a.keys() & b.keys()
    lines = [f"Checked in both runs · {len(common)} indexes. Earlier only · {len(a.keys() - b.keys())}. "
             f"Later only · {len(b.keys() - a.keys())}."]
    tokens = set(re.findall(r"[\w.-]+", question.rstrip(".?!")))
    selected = (a.keys() | b.keys()) & tokens
    for name in sorted(selected)[:5]:
        values = [_observed(counts[name]) if name in counts else "not checked" for counts in (a, b)]
        lines.append(f"{_names([name])} · {values[0]} → {values[1]}.")
        old.facts.append(f"{_names([name])} · {values[0]}")
        new.facts.append(f"{_names([name])} · {values[1]}")
    for run, values in [(old, a), (new, b)]:
        run.facts.append(f"Common set · {sum(bool(values[k]) for k in common)} active of {len(common)}")
    if not common:
        return lines + ["There is no shared set to compare. A change in the overall rate cannot establish a change in activity."]
    went_quiet = {k for k in common if a[k] and not b[k]}
    became_active = {k for k in common if b[k] and not a[k]}
    first = sum(bool(a[k]) for k in common)
    last = sum(bool(b[k]) for k in common)
    lines.append(f"Active in the shared set · {first} ({first / len(common):.2%}) → {last} ({last / len(common):.2%}).")
    legacy = old.untyped or new.untyped
    if legacy:
        lines.append("Index types unverified. A missing positive count in a checked legacy row is not a measured zero.")
    if not went_quiet and not became_active:
        lines.append("The same shared indexes reported events in both runs." if legacy
                     else "No shared index switched between active and quiet.")
        if a.keys() != b.keys():
            lines.append("Any difference in the overall activity rate comes from which indexes were checked.")
    for group, label, old_state, new_state in [(went_quiet, "Active to quiet", "active", "quiet"),
                                               (became_active, "Quiet to active", "quiet", "active")]:
        if group:
            if legacy:
                label = "Events only earlier" if group is went_quiet else "Events only later"
                old_state, new_state = ("reported", "none reported") if group is went_quiet else ("none reported", "reported")
            lines.append(f"{label} · {len(group)} ({_names(group)}).")
            for k in sorted(group)[:5]:
                if k not in selected:
                    transition = (f"{_observed(a[k])} → {_observed(b[k])}" if legacy
                                  else f"{a[k]:,} → {b[k]:,} events")
                    lines.append(f"{_names([k])} · {transition}.")
            old.facts.append(f"{_names(group)} · {old_state}")
            new.facts.append(f"{_names(group)} · {new_state}")
    changed = {k for k in common if a[k] != b[k] and (a[k] or b[k])}
    if legacy:
        lines.append(f"{len(changed - went_quiet - became_active)} shared indexes had different positive event counts.")
    else:
        lines.append(f"Recorded event counts differed for {len(changed)} shared indexes.")
    if re.search(r"\b(which|names?|details?|volume|counts?)\b", question, re.I):
        for k in sorted(changed - selected - went_quiet - became_active, key=lambda k: (-abs(b[k] - a[k]), k))[:5]:
            lines.append(f"{_names([k])} · {a[k]:,} → {b[k]:,} events.")
            for run, value in [(old, a[k]), (new, b[k])]:
                run.facts.append(f"{_names([k])} · {value:,} events")
    return lines


def _objects(old, new):
    graphs = [run.report.blueprint.get("object_dependencies") for run in (old, new)]
    for run, graph in zip((old, new), graphs):
        objects = graph.get("objects") if isinstance(graph, dict) else None
        run.facts.append(f"Object inventory · {len(objects) if isinstance(objects, list) else 'unavailable'}")
    try:
        diff = compare_graphs(*graphs)
    except HTTPException:
        return "Object identities could not be matched across these runs. Definition changes are unknown."
    counts = diff["counts"]
    text = (f"Verified object matches · {counts['changed']} visible relationships or properties differed, "
            f"{counts['same']} matched. Observed only earlier · {counts['earlier_only']}. Only later · {counts['latest_only']}.")
    if counts["coverage"]:
        text += f" Inspection coverage differed for {counts['coverage']} matches. This alone cannot establish an edit."
    if diff.get("different_alert_basis"):
        text += " Alert rows were excluded because the reports used different alert selection criteria."
    if "alerts" in diff["kinds"]:
        text += " MCP alert rows overlap saved searches. They do not establish alert activity or completeness."
    if "lookups" in diff["kinds"]:
        text += " Lookup comparisons cover file metadata only."
    if diff["limited"] or any(diff["omitted"]) or old.report.partial or new.report.partial:
        text += " Definition coverage is incomplete. Extraction differences can change what is visible."
    return text


def _topics(old, new, question):
    lines = []
    for key, label in TOTALS.items():
        if key == "total_indexes" or label.lower() not in question.lower():
            continue
        values = []
        for run in (old, new):
            value = _display(_count(run.report.blueprint["overview"].get(key)))
            values.append(value)
            run.facts.append(f"{label} · {value}")
        lines.append(f"Recorded {label} · {' → '.join(values)}.")
    for key, (label, title, _) in SECTIONS.items():
        if label.lower().rstrip("s") not in question.lower():
            continue
        sets = []
        for run in (old, new):
            items = run.report.blueprint.get(key)
            names = ({row[title].strip() for row in items} if isinstance(items, list) and all(
                isinstance(row, dict) and isinstance(row.get(title), str) for row in items) else None)
            sets.append(names)
            run.facts.append(f"{label} · {len(names) if names is not None else 'unknown'} distinct titles")
        before, after = sets
        if before is None or after is None:
            lines.append(f"{label} · one or both lists are unavailable.")
        else:
            lines.append(f"{label} by exact title · {len(before & after)} in both, {len(before - after)} only earlier, "
                         f"{len(after - before)} only later. A missing title does not prove resolution.")
    if re.search(r"\balerts?\b", question, re.I):
        for label, run in (("Earlier", old), ("Later", new)):
            fact = alerts.describe(alerts.summary(run.report.blueprint.get("object_dependencies")))
            lines.append(f"{label} · {fact}")
            run.facts.append(fact)
    if re.search(r"\b(?:objects?|dependencies|dashboards?|definitions?|saved searches|macros?|alerts?|what changed)\b", question, re.I):
        lines.append(_objects(old, new))
    return lines


def answer(primary: Snapshot, other: Snapshot, question: str) -> dict:
    """Both citations follow chronological order, regardless of picker order."""
    old, new = [Run(s) for s in sorted((primary, other), key=lambda s: s.timestamp)]
    lines = ["**Saved report comparison**",
             f"Earlier [1] · {old.report.label}  \nLater [2] · {new.report.label}"]
    if dashboard_chat_intent(question):
        lines.append(DASHBOARD_GUIDANCE)
    elif re.search(r"\b(?:live search|right now|run (?:a |the )?(?:search|query))\b", question, re.I):
        lines.append("These are saved observations. Choose **Latest + live** for current conditions or dashboard planning.")
    else:
        score = f"Readiness · {_display(old.score)} → {_display(new.score)}"
        if old.score is not None and new.score is not None:
            delta = new.score - old.score
            score += f" ({delta:+d} points)" if delta else " (unchanged)"
        lines.extend([f"**Recorded values [1] [2]**",
                      f"- {score}.\n- Inventory · {_display(old.inventory)} → {_display(new.inventory)} indexes."
                      f"\n- 24-hour activity · {old.coverage} → {new.coverage}.",
                      "**Matched evidence [1] [2]**",
                      "\n".join(f"- {line}" for line in _matched(old, new, question) + _topics(old, new, question))])
        limits = []
        if old.counts is None or new.counts is None or old.counts.keys() != new.counts.keys():
            limits.append("The overall rates and scores use different or unverified coverage. They alone cannot establish improvement or decline.")
        if old.inventory != new.inventory or old.inventory_limited or new.inventory_limited:
            limits.append("Inventory differences can reflect visibility or collection scope. They do not prove creation or deletion.")
        if old.report.partial or new.report.partial:
            limits.append("Object definition coverage was partial.")
        if not old.window or not new.window:
            limits.append("At least one exact 24-hour window is unavailable.")
        if old.untyped or new.untyped:
            limits.append("Legacy rows without counts cannot prove zero events. Current activity is unknown.")
        else:
            limits.append("Quiet means no events were observed in that saved window. Current activity is unknown.")
        lines.append("**Coverage limits**  \n" + " ".join(limits))
        if re.search(r"\b(?:recommend|suggest|next steps?|why)\b", question, re.I):
            lines.append("To investigate the cause, recheck the same index names over equal time windows with the same permissions.")
    return {
        "response": "\n\n".join(lines),
        "report_timestamp": primary.timestamp, "compare_report_timestamp": other.timestamp,
        "report_source": primary.filename, "compare_report_source": other.filename,
        "capability_usage": [{"name": "discovery_report", "title": "Compared discovery reports", "category": "discovery",
                              "contribution": "Only these two saved reports were used.",
                              "chunks": [old.chunk(1), new.chunk(2)]}],
        "tool_calls": [], "iterations": 0, "conversation_history": [], "follow_on_actions": [], "has_follow_on": False,
    }
