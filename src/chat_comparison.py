"""Two registered discovery blueprints, ordered by run time. No latest-run lookup or external calls."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from fastapi import HTTPException

from capabilities.tools.dashboard_service import dashboard_chat_intent
from chat_reports import DASHBOARD_GUIDANCE, SECTIONS, TOTALS, Snapshot
from workbench.comparison import compare_graphs
from report_review import dependency_question, index_references as index_references, named_indexes, reference_summary
from discovery import alerts
from discovery.briefing_changes import compare_environment
from discovery.index_activity import event_counts, event_window, inventory_untyped, metric_points, nonnegative_count as _count
from discovery.inventory_facts import inventory_evidence, recorded_total


def requests_pair(question: str) -> bool:
    """Never silently choose a second run for an explicit historical comparison."""
    return bool(re.search(
        r"\b(?:compare|contrast|differences? between|changed between)\b.{0,70}\b(?:reports|runs|discoveries|snapshots|blueprints)\b"
        r"|\bcompare\b.{0,45}\b(?:report|run|discovery|snapshot)\b.{0,35}\b(?:with|against|to|vs)\b",
        question, re.I,
    ))


def _display(value):
    return str(value) if value is not None else "unknown"


def _names(values):
    # Index names are report data, never Markdown or instructions.
    safe = [name for name in sorted(values) if re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", name)]
    return ", ".join(f"`{name}`" for name in safe[:5]) or "names unavailable"


@dataclass
class Run:
    report: Snapshot
    facts: list[str] = field(default_factory=list, init=False)
    sources: list[str] = field(default_factory=list, init=False)
    counts: dict[str, int | None] | None = field(default=None, init=False)
    records: dict = field(default_factory=dict, init=False)
    points: dict[str, int] = field(default_factory=dict, init=False)
    untyped: bool = field(default=False, init=False)
    window: list[int] | None = field(default=None, init=False)
    inventory_limited: bool = field(default=False, init=False)

    def __post_init__(self):
        bp = self.report.blueprint
        overview = bp["overview"]
        score = bp.get("readiness_score")
        self.score = _count(score if score is not None else overview.get("readiness_score"))
        self.inventory = _count(overview.get("total_indexes"))
        self.inventory_label = _display(recorded_total(bp, "total_indexes"))
        self.facts.append(f"Readiness {_display(self.score)} · indexes {self.inventory_label}")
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
            self.untyped = inventory_untyped(bp)
            if measured.get("status") == "measured" and n and a is not None and a <= n:
                self.coverage = f"{a} of {n} active ({a / n:.2%})"
                if self.untyped:
                    self.coverage += " as reported"
                self.counts = event_counts(bp, n, a, records=self.records)
                if self.counts is not None:
                    try:
                        self.window = event_window(measured)
                        if self.window:
                            self.points = metric_points(bp)
                    except ValueError:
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
                "why": [f"[{number}] {self.report.label}" + (" · " + " · ".join(self.sources) if self.sources else "")],
                "snippet": "\n".join(self.facts)}


def activity_record(snapshot: Snapshot, index: str) -> dict:
    """One authorized ledger observation, without exposing the rest of the blueprint."""
    run = Run(snapshot)
    record = run.records.get(index) if run.counts is not None else None
    return {
        "timestamp": snapshot.timestamp, "file": snapshot.filename,
        "index": index, "window": run.window, "untyped": run.untyped,
        "state": "incomplete" if run.counts is None else "present" if record else "not_checked",
        "fields": record, "metric_points": run.points.get(index),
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
                               "records": [old.records.get(name), new.records.get(name)],
                               "points": [old.points.get(name), new.points.get(name)]})
    return result


def _observed(value):
    return "count unknown" if value is None else f"{value:,} events"


def _matched(old, new, question):
    a, b = old.counts, new.counts
    if a is None or b is None:
        return ["Per-index evidence is incomplete. The reports cannot establish which indexes changed activity."]
    common = a.keys() & b.keys()
    lines = [f"Checked in both runs · {len(common)} indexes. Earlier only · {len(a.keys() - b.keys())}. "
             f"Later only · {len(b.keys() - a.keys())}."]
    selected = named_indexes(question, a.keys() | b.keys() | old.points.keys() | new.points.keys())
    for name in sorted(selected)[:5]:
        values = [(_observed(run.counts[name]) if name in run.counts else
                   f"{run.points[name]:,} metric points (outside the event check)" if name in run.points
                   else "not checked") for run in (old, new)]
        lines.append(f"{_names([name])} · {values[0]} → {values[1]}.")
        old.facts.append(f"{_names([name])} · {values[0]}")
        new.facts.append(f"{_names([name])} · {values[1]}")
        if dependency_question(question):
            for i, run in enumerate((old, new), 1):
                summary = reference_summary(run.report, name)
                run.facts.append(summary)
                lines.append(f"[{i}] {summary}")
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
                old_state, new_state = ("reported", "count unknown") if group is went_quiet else ("count unknown", "reported")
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
            value = _display(recorded_total(run.report.blueprint, key))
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


def _inventory(old, new, question):
    evidence = [inventory_evidence(run.report.blueprint, question, partial=run.report.partial, comparison=True)
                for run in (old, new)]
    if not all(evidence):
        return []
    lines = []
    for i, (run, rows) in enumerate(zip((old, new), evidence), 1):
        run.sources = [path for path, _ in rows]
        run.facts = [text for _, text in rows]
        label = "Earlier" if i == 1 else "Later"
        lines.append(f"**{label} [{i}]**  \n" + "\n".join(f"- {text}" for text in run.facts))
    if any("version" not in path for path, _ in evidence[0]):
        lines.append("Counts describe each caller’s visible scope. A difference alone cannot establish an addition or removal.")
    return lines


_CHANGE_SUBJECTS = re.compile(
    r"\b(?:(?P<apps>apps?|applications?)|(?P<views>dashboards?|views?)|(?P<saved_searches>saved search(?:es)?)"
    r"|(?P<macros>macros?)|(?P<alerts>alerts?)|(?P<platform>splunk (?:platform )?versions?|platform)"
    r"|(?P<versions>versions?)|(?P<environment>environment))\b"
)
_CHANGE_WORDS = set("""
    a across added all an and any are between both can changed changes change compare contrast deleted did
    differ different differences discovery do earlier for from has have how in installed later list many me my
    of or our please removed report reports run runs saved selected show snapshot snapshots splunk the these
    this to two updated were what which you
""".split())


def _change_topics(question):
    """Do not substitute a whole-group comparison for a named, filtered or index question."""
    q = " ".join(question.lower().split())
    if re.fullmatch(r"what (?:has )?changed(?: (?:between|across|in) (?:the |these )?(?:last )?(?:two )?(?:runs|reports|snapshots))?[?.!]*", q):
        return {"apps", "platform", "views", "saved_searches", "macros", "alerts", "activity"}
    if not re.search(r"\b(?:change[ds]?|compare|contrast|differ|different|differences|added|removed|deleted|updated)\b", q):
        return None
    if re.search("[^a-z ,.?&!]", q) or set(re.findall("[a-z]+", _CHANGE_SUBJECTS.sub(" ", q))) - _CHANGE_WORDS:
        return None
    topics = {m.lastgroup for m in _CHANGE_SUBJECTS.finditer(q)}
    if not topics or topics == {"platform"}:  # Scalar Splunk version questions have a dedicated inventory answer.
        return None
    if topics == {"environment"}:
        return {"apps", "platform", "views", "saved_searches", "macros", "alerts"}
    if "versions" in topics and not re.search(r"\b(?:apps?|applications?) versions?\b|\bversions? of (?:installed )?(?:apps?|applications?)\b", q):
        topics.update(("platform", "apps"))
        if topics.intersection({"alerts", "views", "macros", "saved_searches"}):
            topics.remove("versions")  # A list of categories asks for all recorded fields, including version.
    return topics


def _identifier(text):
    # Saved names and versions are data. Keep markup, links and forged citations out of Chat.
    if isinstance(text, str) and re.fullmatch(r"""[\w .,()'":/@+→·-]{1,160}""", text) and "://" not in text:
        return f"`{text}`"
    return "(see Briefing)"


def _record_label(row):
    name = _identifier(row["name"])
    if row["app"] and row["app"] != row["name"]:
        return _identifier(row["app"]) + " / " + name
    return name


def _environment(old, new, topics):
    """Summarize only the fields compared by Briefing, with independent pointers into both snapshots."""
    groups = compare_environment(old.report.blueprint, new.report.blueprint)["groups"]
    groups = [group for group in groups if group["kind"] in topics]
    lines = ["**Environment changes [1] [2]**"]
    for run in (old, new):
        run.facts.clear()
    for group in groups:
        kind = group["kind"]
        label, counts = group["label"], group["counts"]
        for run, path in zip((old, new), group["paths"]):
            if path:
                run.sources.append(path)
        if group["reason"]:
            text = f"{label} · comparison unavailable. {group['reason']}"
            lines.append("- " + text)
            for run in (old, new):
                run.facts.append(text)
            continue
        rows = group["rows"]
        versions = kind in {"apps", "platform"} and "versions" in topics
        changed = [(row, field) for row in rows if row["state"] == "changed" for field in row["changes"]
                   if not versions or field["field"] == "Version"]
        matched = counts["changed"] + counts["same"] + counts["coverage"]
        delta = (f"Recorded version differences · {len(changed)}" if versions
                 else f"Records with changes · {counts['changed']}")
        text = f"{matched} paired. {delta}" if matched else "No paired records. Changes are unknown"
        if matched and not changed and not counts["same"] and not counts["changed"]:
            text = "No fully comparable records. Changes are unknown"
        gaps = counts["coverage"] + sum(bool(r["gaps"]) for r in rows if r["state"] == "changed")
        if gaps:
            text += f". Pairs with coverage gaps · {gaps}"
        if counts["earlier_only"] or counts["later_only"]:
            text += f". Earlier only · {counts['earlier_only']}. Later only · {counts['later_only']}"
        lines.append(f"- **{label}** · {text}.")
        for run, key in ((old, "earlier_only"), (new, "later_only")):
            run.facts.append(f"{label} · {matched} paired, {counts[key]} seen only here.")
        # Keep examples short even when comparing many classes of objects.
        for row, field in changed[:3 if len(groups) == 1 else 1]:
            detail = f"{_record_label(row)} · {field['field']}"
            before, after = _identifier(field["before"]), _identifier(field["after"])
            lines.append(f"  - {detail} · {before} [1] → {after} [2].")
            for run, path, value in zip((old, new), row["paths"], (before, after)):
                run.facts.append(f"{detail} · {value}")
                if path:
                    run.sources.append(path)
        if not changed or len(groups) == 1:
            for i, (run, key) in enumerate(((old, "earlier_only"), (new, "later_only"))):
                example = next((r for r in rows if r["state"] == key), None)
                if example and example["paths"][i]:
                    text = f"Listed only in [{i + 1}] · {_record_label(example)}"
                    lines.append("  - " + text)
                    run.facts.append(text)
                    run.sources.append(example["paths"][i])
    for run in (old, new):
        run.sources = list(dict.fromkeys(run.sources)) or ["overview"]
    limits = ["Records found in only one report can reflect visibility or coverage. They cannot prove creation or removal."]
    if "views" in topics:
        limits.append("Views include dashboards and other view types.")
    if "alerts" in topics:
        limits.append("Alert candidates overlap saved searches. Settings cannot establish whether an alert fired.")
    if topics & {"views", "saved_searches", "macros"}:
        limits.append("Matching visible fields cannot establish identical definitions.")
    result = ["\n".join(lines), " ".join(limits) + " See **What changed?** in Briefing to inspect the records."]
    if "activity" in topics:
        result.extend(["**Index activity [1] [2]**", "\n".join(_matched(old, new, ""))])
        for run in (old, new):
            if run.counts is not None:
                run.sources.extend(["discovery_metrics.freshness", "finding_ledger"])
        if not old.window or not new.window:
            result.append("At least one exact index measurement window is unavailable.")
    return result


def _named_object_request(question):
    # A whole-graph diff cannot answer questions about a single titled object.
    # Keep named index/dependency questions on the existing ledger route.
    if re.search(r"\bindex(?:es)?\b", question, re.I):
        return False
    return bool(re.search(
        r"\b(?:app|application|view|dashboard|saved search|macro|lookup|alert|object)\b"
        r"(?! (?:coverage|definitions?|inventory|counts?|dependencies|relationships?)\b)"
        r"|\b(?:views|dashboards|saved searches|macros|apps|objects) (?:named|called|titled)\b"
        r"|\b(?:named|called|titled)\b.{1,80}\b(?:views|dashboards|saved searches|macros|apps|objects)\b",
        question, re.I))


def _changed_definitions(old, new, subject):
    kind = subject.lower().replace(" ", "_")
    groups = compare_environment(old.report.blueprint, new.report.blueprint)["groups"]
    group = next(g for g in groups if g["kind"] == kind)
    counts = group["counts"]
    paired = sum(counts[k] for k in ("changed", "coverage", "same"))
    if group["reason"] or not paired:
        text = f"Change count for {subject} unknown. " + (group["reason"] or "No shared identities were verified.")
    else:
        text = (f"Among {paired} verified matches for {subject}, {counts['changed']} had different visible relationships "
                f"or properties. Coverage gaps affected {counts['coverage']} others. "
                "This comparison cannot establish edits to hidden definitions.")
    for run in (old, new):
        run.sources = ["object_dependencies" if "object_dependencies" in run.report.blueprint else "overview"]
        run.facts = [text]
    return text + " [1] [2]"


def answer(primary: Snapshot, other: Snapshot, question: str) -> dict:
    """Both citations follow chronological order, regardless of picker order."""
    old, new = [Run(s) for s in sorted((primary, other), key=lambda s: s.timestamp)]
    topic = {}
    lines = ["**Saved report comparison**",
             f"Earlier [1] · {old.report.label}  \nLater [2] · {new.report.label}"]
    if dashboard_chat_intent(question):
        lines.append(DASHBOARD_GUIDANCE)
    elif re.search(r"\b(?:live search|right now|run (?:a |the )?(?:search|query))\b", question, re.I):
        lines.append("These are saved observations. Choose **Latest + live** for current conditions or dashboard planning.")
    elif changed := re.fullmatch(r"how many (views|saved searches|macros) (?:have )?changed[?.!]*", question.strip(), re.I):
        topic = {"comparison_topic": "environment"}
        lines.append(_changed_definitions(old, new, changed.group(1)))
    elif topics := _change_topics(question):
        topic = {"comparison_topic": "environment"}
        lines.extend(_environment(old, new, topics))
    elif inventory := _inventory(old, new, question):
        lines.extend(inventory)
    elif _named_object_request(question):
        for run in (old, new):
            run.sources = ["object_dependencies" if "object_dependencies" in run.report.blueprint else "overview"]
            run.facts = ["No individual object identity verified for this question."]
        lines.append("Change to the requested object is unknown [1] [2]. A name alone cannot establish a match. "
                     "Check its app, owner and verified identity in both saved reports before comparing definitions.")
    else:
        score = f"Readiness · {_display(old.score)} → {_display(new.score)}"
        if old.score is not None and new.score is not None:
            delta = new.score - old.score
            score += f" ({delta:+d} points)" if delta else " (unchanged)"
        lines.extend([f"**Recorded values [1] [2]**",
                      f"- {score}.\n- Inventory · {old.inventory_label} → {new.inventory_label} indexes."
                      f"\n- 24-hour activity · {old.coverage} → {new.coverage}.",
                      "**Matched evidence [1] [2]**",
                      "\n".join(f"- {line}" for line in _matched(old, new, question) + _topics(old, new, question))])
        limits = []
        if old.counts is None or new.counts is None or old.counts.keys() != new.counts.keys():
            limits.append("The overall rates and scores use different or unverified coverage. They alone cannot establish improvement or decline.")
        if old.inventory != new.inventory or old.inventory_limited or new.inventory_limited:
            limits.append("Inventory differences can reflect visibility or collection scope. They do not prove creation or deletion.")
        if re.search(r"\b(?:volume|percentage|failure rate|percent|outage)\b", question, re.I):
            limits.append("The percentage measures checked indexes with events. It cannot establish expected volume, a failure rate or an outage.")
        if re.search(r"\b(?:costs?|billed|budget|saving[s]?|capacity)\b", question, re.I):
            limits.append("Event counts alone cannot establish cost or capacity. Compare billed usage over equivalent periods, peak rates and expected demand.")
        if re.search(r"\b(?:retir\w*|decommission\w*|remov\w*)\b", question, re.I):
            limits.append("These counts cannot clear an index for retirement. Check actual executions, access, retention and ownership.")
        if old.report.partial or new.report.partial:
            limits.append("Object definition coverage was partial.")
        if not old.window or not new.window:
            limits.append("At least one exact 24-hour window is unavailable.")
        else:
            separation = min(old.window[1], new.window[1]) - max(old.window[0], new.window[0])
            minutes, seconds = divmod(abs(separation), 60)
            hours, minutes = divmod(minutes, 60)
            label = "Overlap" if separation > 0 else "Gap"
            limits.append(f"{label} · {hours}h {minutes}m {seconds}s." if separation else "Adjacent windows.")
        if old.untyped or new.untyped:
            limits.append("Legacy rows without counts cannot prove zero events. Current activity is unknown.")
        else:
            limits.append("Quiet means no events were observed in that saved window. Current activity is unknown.")
        lines.append("**Coverage limits**  \n" + " ".join(limits))
        if re.search(r"\b(?:recommend|suggest|next steps?|why)\b", question, re.I):
            lines.append("To investigate the cause, recheck the same index names over equal time windows with the same permissions.")
    return {
        "response": "\n\n".join(lines),
        "report_route": "local", **topic,
        "report_timestamp": primary.timestamp, "compare_report_timestamp": other.timestamp,
        "report_source": primary.filename, "compare_report_source": other.filename,
        "capability_usage": [{"name": "discovery_report", "title": "Compared discovery reports", "category": "discovery",
                              "contribution": "Only these two saved reports were used.",
                              "chunks": [old.chunk(1), new.chunk(2)]}],
        "tool_calls": [], "iterations": 0, "conversation_history": [], "follow_on_actions": [], "has_follow_on": False,
    }
