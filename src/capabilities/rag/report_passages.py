"""Bounded projections of saved Discovery JSON. Never index a raw report prefix."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from discovery.inventory_facts import platform_evidence, recorded_total
from discovery.report_brief import activity_breakdown, definition_coverage
from incognito.patterns import SECRET_PATTERNS, looks_like_generated_token, token_candidates

# This is a parse budget, independent of the much smaller text preview budget.
MAX_REPORT_BYTES = 8 * 1024 * 1024
REPORT_PREFIXES = ("v2_intelligence_blueprint_", "v2_ai_summary_")
OBJECT_KINDS = ("saved_searches", "views", "macros", "lookups", "data_models", "alerts")
INVENTORIES = ("indexes", "sourcetypes", "hosts", "sources", "kv_collections")
STEPS = (*INVENTORIES, "installed_apps", "platform_info", "license_usage_24h", "index_details",
         "analytics:recent_index_activity", "analytics:recent_metric_activity",
         *("knowledge_objects:" + kind for kind in OBJECT_KINDS))
LEDGER_NAMES = {"index": "name", "index_detail": "name", "sourcetype": "sourcetype",
                "host": "host", "source": "source", "kv_collection": "collection"}
# No bodies, executable text, links, named users, credentials or serialized nested values.
_IDENTIFIER = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_:.+-]{0,95}")
_LABEL = re.compile(r"[\w .,()&+’'-]{1,140}")
_UNSAFE = re.compile(
    r"(?i)password|passwd|secret|bearer|authorization|token|private.key|api.key|access.key|"
    r"\b(?:ignore|disregard|override|prompt|instructions?|execute|assistant|system message|"
    r"upload|exfiltrate|reveal|delete|erase|send|bypass|outputlookup|sendemail)\b|[a-f0-9]{32,}"
)


class SkippedReport(ValueError):
    """A fixed coverage reason, never report text or a parser diagnostic."""


@dataclass
class ReportPassage:
    section: str
    content: str
    metadata: dict


def _obj(value):
    return value if isinstance(value, dict) else {}


def _rows(value):
    return value if isinstance(value, list) else []


def _text(value, pattern=_IDENTIFIER):
    if not isinstance(value, str) or not pattern.fullmatch(value) or _UNSAFE.search(value):
        return ""
    if any(p.search(value) for p in SECRET_PATTERNS) or any(
            looks_like_generated_token(m["value"]) for m in token_candidates(value)):
        return ""
    return value.strip()


def _count(value):
    return str(value) if type(value) is int and 0 <= value < 10**20 else "unknown"


def _flag(value):
    return "yes" if value is True else "no" if value is False else "unknown"


def _status(row):
    state = row.get("status")
    return state if state in ("ok", "error", "skipped", "unsupported", "limited", "partial",
                              "inconsistent", "unavailable", "timeout", "failed") else "unknown"


def _overview_counts(report, keys):
    for key in keys:
        value = recorded_total(report, "total_" + key)
        if isinstance(value, str) and value.startswith("≥"):
            value += " (lower bound)"
        yield f"{key.replace('_', ' ')} {value if value is not None else 'unknown'}"


def _sample(values, cap):
    # Include the tail of long name lists. Keep original positions for citations.
    n = len(values)
    if n <= cap:
        return enumerate(values)
    # Put both ends on the first page, even with a smaller preview setting.
    order = [0, cap - 1, *range(1, cap - 1)]
    positions = (i * (n - 1) // (cap - 1) for i in order)
    return ((i, values[i]) for i in positions)


def _app_entries(items):
    for i, item in _sample(items, 200):
        row = _obj(item)
        name = _text(row.get("name"))
        if name:
            version = _text(row.get("version")) or "unknown"
            yield f"[{i}] {name} version {version}, disabled {_flag(row.get('disabled'))}"


def _ledger_entries(report):
    # Select examples per kind across the ledger. Thousands of index rows must
    # not crowd later kinds out, and findings/data can contain entire queries.
    examples = {}
    for i, item in enumerate(_rows(report.get("finding_ledger"))):
        row = _obj(item)
        kind = row.get("kind")
        if not isinstance(kind, str) or kind not in LEDGER_NAMES:
            continue
        if len(examples.get(kind, ())) >= (40 if kind == "kv_collection" else 4):
            continue
        data = _obj(row.get("data"))
        name = _text(data.get(LEDGER_NAMES[kind]) or data.get("name") or data.get("title"))
        if name:
            if kind == "kv_collection":
                count = data.get("record_count")
                if isinstance(count, str) and re.fullmatch(r"[0-9]{1,19}", count):
                    count = int(count)
                name += f" ({_count(count)} records)"
            examples.setdefault(kind, []).append(f"[{i}] {name}")
    for kind, values in examples.items():
        for value in values:
            yield f"{kind.replace('_', ' ')} {value}"


def _inspection_entries(report):
    graph = _obj(report.get("object_dependencies"))
    sources = _obj(graph.get("sources"))
    counts = definition_coverage(report)
    yield f"Graph limited {_flag(graph.get('limited'))}. Static references cannot establish execution or rule out other consumers."
    for kind in OBJECT_KINDS:
        source = _obj(sources.get(kind))
        coverage = counts.get(kind)
        if not source and not coverage:
            continue
        label = kind.replace("_", " ")
        state = _status(source)
        if coverage:
            yield (f"{label} source {state}, listed {coverage['listed']}, inspected {coverage['inspected']}, "
                   f"app scoped and inspected {coverage['scoped_inspected']}, limited {_flag(coverage['limited'])}")
        else:
            yield f"{label} source {state}, inspection coverage unverified"


def _step_entries(report):
    steps = _obj(report.get("discovery_step_status"))
    for key in STEPS:
        if key not in steps:
            continue
        row = _obj(steps[key])
        status = _status(row)
        rows = _count(row.get("rows")) if status == "ok" else "unknown"
        if rows == "0" and (row.get("rows_confirmed") is False or row.get("truncated") is not False):
            rows = "unknown"
        yield (f"{key} {status}, rows {rows}, row limit {_count(row.get('row_limit'))}, "
               f"truncated {_flag(row.get('truncated'))}")


def _blueprint(report, add):
    overview = _obj(report.get("overview"))
    profile = _obj(report.get("environment_profile"))
    if not report or report.get("overview") == {}:
        add("overview", "overview" if "overview" in report else "", "Overview",
            ["No inventory totals in the overview. Counts and coverage unknown."])
    if overview:
        add("overview", "overview", "Recorded inventory · check collection limits",
            _overview_counts(report, (*INVENTORIES, "knowledge_objects", "apps")))
        if _obj(overview.get("knowledge_object_counts")):
            add("object_inventory", "overview.knowledge_object_counts", "Standard knowledge object listings",
                _overview_counts(report, (k for k in OBJECT_KINDS if k != "alerts")))
    if overview or profile:
        paths, version = platform_evidence(report)
        platform = profile or overview
        deployment = _text(platform.get("deployment_type")) or "unknown"
        roles = ", ".join(filter(None, (_text(x) for x in _rows(platform.get("server_roles"))[:20])))
        add("platform", "environment_profile" if profile else "overview", "Splunk platform",
            [_text(version, re.compile(r"[\w .+·-]{1,180}")).rstrip(".") or "Splunk version unknown",
             f"Deployment {deployment}, server roles {roles or 'unknown'}"], evidence_paths=paths)

    apps = _obj(profile.get("installed_apps"))
    if apps:
        status = _status(apps)
        step = _obj(_obj(report.get("discovery_step_status")).get("installed_apps"))
        if step and (status == "unknown" or _status(step) != "ok"):
            status = _status(step)
        items = _rows(apps.get("items"))
        truncated = True if step.get("truncated") is True else apps.get("truncated", step.get("truncated"))
        prefix = f"Installed apps and add-ons · collection {status}, truncated {_flag(truncated)}"
        total = recorded_total(report, "total_apps")
        add("installed_apps", "environment_profile.installed_apps", prefix,
            [f"Recorded apps {total if total is not None else 'unknown'}"])
        if status in ("ok", "unknown", "partial", "limited"):
            add("app_versions", "environment_profile.installed_apps.items", prefix + " · selected versions",
                _app_entries(items), pages=8)

    if report.get("object_dependencies"):
        add("dependencies", "object_dependencies", "Object dependencies and definition inspection coverage",
            _inspection_entries(report))
    if _obj(report.get("discovery_metrics")).get("freshness"):
        activity = activity_breakdown(report)
        text = "Activity measurement unverified. Check the ledger and collection limits."
        if activity:
            unit = "event indexes" if activity["typed"] else "names"
            text = (f"{activity['active']} of {activity['checked']} checked {unit} had positive counts. "
                    "This measures activity in the checked set only.")
        add("activity", "discovery_metrics.freshness", "Index activity", [text])
    add("collection_limits", "discovery_step_status", "Collection steps and limits", _step_entries(report), pages=2)
    for root in ("overview", "discovery_metrics"):
        limits = _obj(_obj(report.get(root)).get("row_limits"))
        if limits:
            add("row_limits", root + ".row_limits", "Collection row limits",
                (f"{k} {_count(limits[k])}" for k in (*INVENTORIES, "apps", "knowledge_objects") if k in limits))
            break

    ledger = _obj(report.get("finding_ledger_summary"))
    for_summary = (*LEDGER_NAMES, "knowledge_object", "analytics", "step_status")
    add("ledger_coverage", "finding_ledger_summary", "Finding ledger coverage",
        (f"{k} included {_count(row.get('included'))} of {_count(row.get('total'))}, truncated {_flag(row.get('truncated'))}"
         for k in for_summary if (row := _obj(ledger.get(k)))))
    add("ledger", "finding_ledger", "Finding ledger · selected saved names", _ledger_entries(report), pages=3)
    inventory = _obj(report.get("discovered_inventory"))
    for key in INVENTORIES:
        values = _rows(inventory.get(key))
        if not values:
            continue
        label = f"Discovered {key.replace('_', ' ')} · selection from {len(values)} saved names"
        if key + "_total" in inventory:
            label += f", truncated from {_count(inventory[key + '_total'])}"
        add("inventory", "discovered_inventory." + key, label,
            (f"[{i}] {name}" for i, value in _sample(values, 100) if (name := _text(value))), pages=2)


def _summary(report, add):
    # Generated material is never an observation. Exclude the prompt, tasks,
    # SPL, context explorer, upstream messages and user-authored notes.
    narrative = report.get("ai_summary")
    if isinstance(narrative, str) and narrative.strip():
        # Long or formatted summaries may embed SPL and model instructions.
        # Index only known topic names for these, never a sliced raw prefix.
        topics = ("Executive Summary", "Priority Actions", "Quick Wins", "Risk Areas", "Trend Story", "Next Check",
                  "Index activity", "Coverage gaps", "Inventory", "Queue pressure", "Scheduler", "Ingestion")
        excerpt = _text(narrative, re.compile(r"[\w .,()&+’'-]{1,480}"))
        if not excerpt:
            lowered = narrative[:64000].lower()
            labels = [topic for topic in topics if topic.lower() in lowered]
            excerpt = "Topics mentioned · " + ", ".join(labels) if labels else "Narrative available in the saved report"
        add("summary", "ai_summary", "AI Summary · generated, verify against the blueprint",
            [excerpt])
    stats = _obj(report.get("stats"))
    add("summary_counts", "stats", "Generated summary counts · proposals only",
        (f"{key.replace('_', ' ')} {_count(stats[key])}" for key in ("total_queries", "total_tasks", "unknown_items")
         if key in stats))
    for key in ("evidence_brief", "summary_records"):
        add("summary_evidence", key, "Summary evidence and limitations",
            (f"[{i}] {title}, limited {_flag(row.get('limited'))}"
             for i, row in enumerate(_rows(report.get(key))[:12])
             if isinstance(row, dict) and (title := _text(row.get("title"), _LABEL))))


def _reject_constant(_):
    raise ValueError("Invalid JSON number")


def read_passages(path: Path, max_chars: int) -> list[ReportPassage]:
    with path.open("rb") as handle:
        raw = handle.read(MAX_REPORT_BYTES + 1)
    if len(raw) > MAX_REPORT_BYTES:
        raise SkippedReport("oversized_json")
    try:
        report = json.loads(raw.decode("utf-8-sig"), parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise SkippedReport("invalid_json") from None
    if not isinstance(report, dict):
        raise SkippedReport("invalid_report")
    summary = path.name.lower().startswith("v2_ai_summary_")
    metadata = {"report_kind": "summary" if summary else "blueprint"}
    stamp = re.search(r"(\d{8}_\d{6})\.json$", path.name.lower())
    if stamp:
        metadata["report_timestamp"] = stamp[1]
        if summary and report.get("session_id", report.get("timestamp", stamp[1])) != stamp[1]:
            raise SkippedReport("mismatched_run")
    generated = report.get("generated_at")
    if isinstance(generated, str) and len(generated) <= 40:
        try:
            metadata["generated_at"] = datetime.fromisoformat(generated).isoformat()
        except ValueError:
            pass
    result = []
    max_chars = min(max_chars, 1800)

    def add(kind, key, title, parts, pages=1, evidence_paths=""):
        # Never cut a name, count or version into a different plausible value.
        prefix = title + ". " if len(title) + 24 <= max_chars else ""
        fields = {**metadata, "passage_kind": kind, "json_path": "$." + key if key else "$"}
        if evidence_paths:
            fields["evidence_paths"] = evidence_paths
        current = ""
        for part in parts:
            if len(prefix) + len(part) > max_chars:
                continue
            if current and len(current) + len(part) + 2 > max_chars:
                result.append(ReportPassage(title, current, fields.copy()))
                pages -= 1
                if not pages:
                    return
                current = ""
            current = current + ". " + part if current else prefix + part
        if current:
            result.append(ReportPassage(title, current, fields.copy()))

    (_summary if summary else _blueprint)(report, add)
    score = report.get("readiness_score")
    if type(score) is int and 0 <= score <= 100:
        add("readiness", "readiness_score", "Readiness estimate", [f"Readiness score {score}/100"])
    for key, field, title in (("recommendations", "title", "Recommendations"), ("coverage_gaps", "gap", "Coverage gaps"),
                              ("risk_register", "risk", "Recorded risks"), ("suggested_use_cases", "title", "Suggested use cases")):
        add(key, key, title + " · selected report entries",
            (f"[{i}] {name}" for i, row in enumerate(_rows(report.get(key))[:12])
             if isinstance(row, dict) and (name := _text(row.get(field), _LABEL))))
    if not result:
        raise SkippedReport("no_supported_fields")
    return result
