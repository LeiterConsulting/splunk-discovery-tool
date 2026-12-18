"""Static, local evidence. A reference is never proof that a search executed."""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from html import unescape
from pathlib import Path

from discovery.local_analyzer import KIND_KNOWLEDGE_OBJECT, result_kind

SNAPSHOT = re.compile(r"v2_intelligence_blueprint_\d{8}_\d{6}\.json")
MAX_OBJECTS = 6000
MAX_REFERENCES = 12000
# Skip quoted prose, comments and negated or derived values. Deliberately
# narrower than SPL, including when embedded in dashboard definitions.
TOKEN = re.compile(
    r'(?P<skip>```.*?```|"(?:[^"\\]|\\.)*"|\bNOT\s+\([^)]*\))'
    r'|\b(?P<neg>NOT\s+)?(?P<field>index|sourcetype|source|host)\s*=\s*(?P<value>"[^"]*"|[^\s|,\])<>]+)'
    r'|`(?P<macro>[\w.:-]+)(?:\([^`]*\))?`'
    r'|\|\s*(?P<op>savedsearch|inputlookup|lookup|datamodel)\s+(?P<target>"[^"]+"|[\w.:-]+)',
    re.I | re.S,
)
KINDS = {"savedsearch": "saved_searches", "inputlookup": "lookups", "lookup": "lookups", "datamodel": "data_models"}


def _searches(data):
    for key in ("search", "qualifiedSearch", "definition", "query"):
        text = data.get(key)
        if isinstance(text, str):
            yield text
    view = data.get("eai:data") or data.get("xml") or ""
    if isinstance(view, str):
        for match in re.finditer(r'<query[^>]*>(.*?)</query>|"query"\s*:\s*("(?:[^"\\]|\\.)*")', view[:65536], re.S):
            if match[1]:
                yield unescape(match[1].replace("<![CDATA[", "").replace("]]>", ""))
            else:
                try:
                    yield json.loads(match[2])
                except ValueError:
                    continue


def references(text):
    for match in TOKEN.finditer(text):
        if match["field"] and not match["neg"]:
            clause = text[text.rfind("|", 0, match.start()) + 1:match.start()].lstrip()
            if re.match(r"(?:eval|rename|rex|fieldformat|where|stats)\b", clause, re.I):
                continue
            value = match["value"].strip('"')
            yield (match["field"].lower(), value) if re.fullmatch(r"[\w.:/@-]{1,160}", value) else ("unknown", "dynamic scope")
        elif match["macro"]:
            yield "macros", match["macro"]
        elif match["op"]:
            yield KINDS[match["op"].lower()], match["target"].strip('"')[:160]


def capture(results):
    objects = []
    budget = MAX_REFERENCES
    limited = False
    for item in results:
        if result_kind(item) != KIND_KNOWLEDGE_OBJECT:
            continue
        if len(objects) >= MAX_OBJECTS or budget <= 0:
            limited = True
            break
        data = item.get("data", {}) if isinstance(item, dict) else getattr(item, "data", {})
        if not isinstance(data, dict):
            continue
        refs = set()
        inspected = False
        limited |= len(str(data.get("eai:data", "") or data.get("xml", ""))) > 65536
        for search in _searches(data):
            if not search.strip():
                continue
            inspected = True
            limited |= len(search) > 32768
            for ref in references(search[:32768]):
                if len(refs) >= min(64, budget):
                    limited = True
                    break
                refs.add(ref)
        budget -= len(refs)
        disabled = str(data.get("disabled")).lower()
        objects.append({"app": str(data.get("app") or data.get("eai:acl.app") or data.get("eai:appName") or "(unassigned)")[:160],
                        "name": str(data.get("name") or data.get("title") or "(unnamed)")[:200],
                        "kind": str(data.get("ko_type") or "object")[:60],
                        "disabled": {"1": True, "true": True, "0": False, "false": False}.get(disabled),
                        "inspected": inspected, "refs": sorted(refs)})
    return {"objects": objects, "limited": limited}


def relationships(graph):
    lookup = defaultdict(list)
    objects = graph["objects"]
    for obj in objects:
        lookup[obj["app"], obj["kind"], re.sub(r"\(\d+\)$", "", obj["name"])].append(obj)
    rows = []
    limited = graph["limited"]
    budget = 50000
    for obj in objects:
        stack = [(obj, [])]
        seen = set()
        direct, inferred, other, gaps = set(), {}, set(), set()
        while stack:
            node, via = stack.pop()
            if id(node) in seen:
                continue
            seen.add(id(node))
            if not node["inspected"]:
                gaps.add("Definition unavailable")
            for kind, target in node["refs"]:
                if budget <= 0:
                    limited = True
                    gaps.add("Traversal limit")
                    break
                budget -= 1
                if kind == "index":
                    if via:
                        inferred[target] = " → ".join(via)
                    else:
                        direct.add(target)
                elif kind in ("host", "sourcetype", "source"):
                    other.add(f"{kind}={target}")
                elif kind == "unknown":
                    gaps.add(target)
                else:
                    candidates = lookup[obj["app"], kind, target]
                    if obj["app"] == "(unassigned)" or len(candidates) != 1 or len(via) >= 5 or candidates[0] is obj:
                        gaps.add(f"{kind} · {target}")
                    elif kind != "lookups":
                        stack.append((candidates[0], via + [target]))
                    else:
                        other.add(f"lookup={target}")
        rows.append({k: obj[k] for k in ("app", "kind", "name", "disabled")} |
                    {"direct": sorted(direct), "via": {k: v for k, v in inferred.items() if k not in direct},
                     "sources": sorted(other), "gaps": sorted(gaps)})
    return rows, limited


def activity(report):
    status = report.get("discovery_step_status", {}).get("analytics:recent_index_activity", {})
    metric = report.get("discovery_metrics", {}).get("freshness", {})
    counts = next((r["data"].get("data", {}) for r in report.get("finding_ledger", [])
                   if r.get("data", {}).get("analytics_id") == "recent_index_activity"), {})
    complete = (metric.get("status") == "measured" and status.get("status") == "ok"
                and not status.get("truncated") and not counts.get("truncated"))
    values = {}
    if complete:
        for key, label in (("stale_indexes", "quiet"), ("empty_indexes", "empty")):
            values.update({i: {"state": label, "events": 0} for i in metric.get(key, [])})
        for name, events in counts.get("recent_event_counts", {}).items():
            if isinstance(events, int) and events > 0:
                values[name] = {"state": "active", "events": events}
    return {"measured": complete, "indexes": values, "totals": dict(Counter(v["state"] for v in values.values()))}


def inventory_coverage(graph):
    # A successful inventory response can still omit app attribution and definitions.
    warnings = []
    coverage = {}
    if not isinstance(graph, dict) or not isinstance(graph.get("objects"), list):
        return coverage, warnings
    for obj in graph["objects"]:
        if not isinstance(obj, dict) or not isinstance(obj.get("kind"), str):
            warnings.append("Some dependency metadata could not be read.")
            break
        counts = coverage.setdefault(obj["kind"], {"listed": 0, "scoped": 0, "inspected": 0})
        counts["listed"] += 1
        counts["scoped"] += bool(obj.get("app")) and obj["app"] != "(unassigned)"
        counts["inspected"] += obj.get("inspected") is True
    unscoped = sum(c["listed"] - c["scoped"] for c in coverage.values())
    missing = sum(c["listed"] - c["inspected"] for k, c in coverage.items()
                  if k in {"saved_searches", "alerts", "views", "macros", "data_models"})
    if unscoped:
        warnings.append(f"{unscoped} {'object lacks' if unscoped == 1 else 'objects lack'} an app name. App filters and inferred links may miss consumers.")
    if missing:
        warnings.append(f"{missing} search or dashboard {'definition' if missing == 1 else 'definitions'} could not be inspected. "
                        "Other consumers may be missing.")
    return coverage, warnings


def inspect_report(report):
    graph = report.get("object_dependencies")
    warnings = []
    if graph is None:
        graph = capture(report.get("finding_ledger", []))
        if report.get("finding_ledger_summary", {}).get("knowledge_object", {}).get("truncated"):
            warnings.append("Older report includes only a sample of knowledge objects.")
    rows, limited = relationships(graph)
    if limited:
        warnings.append("Dependency analysis reached a size or traversal limit.")
    status = report.get("discovery_step_status", {})
    steps = [k for k in status if k.startswith("knowledge_objects:")]
    if not steps or any(status[k].get("status") != "ok" or status[k].get("truncated") for k in steps):
        warnings.append("Knowledge object discovery was incomplete or unverified.")
    coverage, notes = inventory_coverage(graph)
    warnings.extend(notes)
    apps = {a["name"] for a in report.get("environment_profile", {}).get("installed_apps", {}).get("items", [])
            if isinstance(a, dict) and a.get("name")}
    sources = {i for row in rows for i in [*row["direct"], *row["via"]]}
    return {"objects": rows, "coverage": coverage, "apps": sorted(apps | {r["app"] for r in rows}),
            "indexes": sorted(sources | set(report.get("discovered_inventory", {}).get("indexes", []))),
            "warnings": warnings}


def environment(directory: Path):
    view = {"objects": [], "indexes": [], "apps": [], "warnings": [], "history": []}
    if not directory.is_dir() or directory.is_symlink():
        return view
    files = sorted((p for p in directory.iterdir() if SNAPSHOT.fullmatch(p.name)), reverse=True)
    remaining = 64 * 1024 * 1024
    for path in files[:12]:
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 24 * 1024 * 1024:
                raise ValueError
            remaining -= path.stat().st_size
            if remaining < 0:
                view["warnings"].append("History reached the 64 MiB reading limit.")
                break
            report = json.loads(path.read_bytes())
            item = {"report": path.name, "at": report["generated_at"], **activity(report)}
            if not view["history"]:
                info = inspect_report(report)
                info["warnings"].extend(view["warnings"])
                view.update(info)
                view["indexes"] = sorted(set(view["indexes"]) | set(item["indexes"]))
            view["history"].append(item)
        except (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError):
            view["warnings"].append(f"Skipped unreadable or oversized report {path.name}.")
    return view
