"""Static, local evidence. A reference is never proof that a search executed."""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from discovery_dependencies import project, references as references
from discovery.local_analyzer import KIND_KNOWLEDGE_OBJECT, result_kind

SNAPSHOT = re.compile(r"v2_intelligence_blueprint_\d{8}_\d{6}\.json")
MAX_OBJECTS = 6000
MAX_REFERENCES = 12000


def _app(data):
    names = [data.get(key) for key in ("app", "eai:acl.app", "eai:appName")]
    for key in ("acl", "eai:acl"):
        if isinstance(data.get(key), dict):
            names.append(data[key].get("app"))
    present = [v for v in names if v is not None and v != ""]
    if not present:
        return None
    app = present[0]
    if isinstance(app, str) and app.strip() and len(app) <= 160 and all(a == app for a in present):
        return app
    return "(unassigned)"


def capture(results, *, dependencies=None, saved_complete=False):
    """Merge only complete, identity-checked Companion pages. Keep raw definitions out of the graph."""
    objects, pending = [], []
    matches = defaultdict(list)
    limited = False
    for item in results:
        if result_kind(item) != KIND_KNOWLEDGE_OBJECT:
            continue
        if len(objects) >= MAX_OBJECTS:
            limited = True
            break
        data = item.get("data", {}) if isinstance(item, dict) else getattr(item, "data", {})
        if not isinstance(data, dict):
            continue
        kind = str(data.get("ko_type") or "object")[:60]
        name = str(data.get("name") or data.get("title") or "(unnamed)")
        state, refs = project(kind, data)
        disabled = str(data.get("disabled")).lower()
        app = _app(data)
        obj = {"app": app or "(unassigned)", "name": name[:200], "kind": kind,
               "disabled": {"1": True, "true": True, "0": False, "false": False}.get(disabled),
               "inspected": state == "inspected", "refs": refs}
        if state in ("limited", "partial"):
            obj["inspection"] = state
        objects.append(obj)
        search = data.get("search")
        if saved_complete and name != "(unnamed)" and isinstance(search, str) and search.strip():
            key = (name, search)
            if kind == "saved_searches":
                matches[key].append(obj["app"])
            elif kind == "alerts" and app is None:
                pending.append((key, obj))
    for key, alert in pending:
        candidates = matches[key]
        if not limited and len(candidates) == 1 and candidates[0] != "(unassigned)":
            alert.update(app=candidates[0], attribution="saved_search_exact")

    sources = {}
    for kind, page in (dependencies or {}).items():
        original = [obj for obj in objects if obj["kind"] == kind]
        expanded = page.get("objects")
        source = sources[kind] = {"listed": len(original), "status": page["status"]}
        if expanded is None:
            continue
        # Reject a stale or inconsistent inventory instead of silently dropping listed objects.
        names = Counter(o["name"] for o in expanded)
        pairs = Counter((o["app"], o["name"]) for o in expanded)
        known = Counter((o["app"], o["name"]) for o in original if o["app"] != "(unassigned)")
        inspected = Counter(o["name"] for o in original if o["inspected"])
        available = Counter(o["name"] for o in expanded if o["inspected"])
        if Counter(o["name"] for o in original) - names or known - pairs or inspected - available:
            source["status"] = "inconsistent"
            continue
        if len(objects) - len(original) + len(expanded) > MAX_OBJECTS:
            limited = True
            source["status"] = "limited"
            continue
        objects = [o for o in objects if o["kind"] != kind] + expanded
        source["verified"] = len(expanded)
        if page.get("identity_scope"):
            source["identity_scope"] = page["identity_scope"]

    budget = MAX_REFERENCES
    for obj in objects:
        if len(obj["refs"]) > budget:
            obj.update(refs=obj["refs"][:budget], inspection="limited", inspected=False)
        limited |= obj.get("inspection") == "limited"
        budget -= len(obj["refs"])
    return {"objects": objects, "limited": limited, **({"sources": sources} if sources else {})}


def relationships(graph):
    lookup = defaultdict(list)
    objects = graph["objects"]
    for obj in objects:
        lookup[obj["app"], obj["kind"], obj["name"]].append(obj)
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
                gaps.add({"partial": "Unsupported or incomplete definition", "limited": "Inspection limit"}.get(
                    node.get("inspection"), "Definition unavailable"))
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
    for kind, entry in graph.get("sources", {}).items():
        if entry.get("status") != "ok":
            reason = {"unverified": "the connection, caller or tool contract could not be verified",
                      "limited": "the time or size limit was reached",
                      "inconsistent": "the inventories did not agree"}.get(
                          entry.get("status"), "the response was unavailable or incomplete")
            warnings.append(f"Companion could not verify {kind.replace('_', ' ')} because {reason}. "
                            "Only the standard inventory is shown.")
        elif kind in coverage:
            coverage[kind]["standard"] = entry["listed"]
            incomplete = Counter(o.get("inspection", "unavailable") for o in graph["objects"]
                                 if o["kind"] == kind and not o["inspected"])
            if incomplete:
                coverage[kind]["incomplete"] = dict(incomplete)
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


def environment(directory: Path, *, comparison=None):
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
            raw = path.read_bytes()
            digest = hashlib.sha256(path.name.encode())
            digest.update(raw)
            report = json.loads(raw)
            item = {"report": path.name, "at": report["generated_at"], "snapshot": digest.hexdigest(), **activity(report)}
            if not view["history"]:
                info = inspect_report(report)
                info["warnings"].extend(view["warnings"])
                view.update(info)
                view["indexes"] = sorted(set(view["indexes"]) | set(item["indexes"]))
            if comparison is not None and item["snapshot"] in comparison:
                comparison[item["snapshot"]] = report.get("object_dependencies")
            view["history"].append(item)
        except (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError):
            view["warnings"].append(f"Skipped unreadable or oversized report {path.name}.")
    return view
