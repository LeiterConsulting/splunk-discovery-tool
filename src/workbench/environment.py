"""Static, local evidence. A reference is never proof that a search executed."""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from discovery_dependencies import VIEW_REASONS, project, references as references
from discovery import alerts
from discovery.companion_objects import _digest, application_name as _app, search_signature
from discovery.index_activity import activity as activity, legacy_untyped
from discovery.local_analyzer import KIND_KNOWLEDGE_OBJECT, result_kind

SNAPSHOT = re.compile(r"v2_intelligence_blueprint_\d{8}_\d{6}\.json")
MAX_OBJECTS = 6000
MAX_REFERENCES = 12000


def _pair_alerts(objects, aliases, sources):
    """Alerts are a subset of saved searches. Never infer ownership from a title."""
    saved = sources.get("saved_searches", {})
    scope = saved.get("identity_scope")
    if not scope or saved.get("status") != "ok":
        return
    parents = defaultdict(list)
    for obj in objects:
        if obj["kind"] == "saved_searches":
            parents[obj["app"], obj["name"]].append(obj)
    paired = {}
    alerts = [obj for obj in objects if obj["kind"] == "alerts"]
    for alert in alerts:
        key = alert["app"], alert["name"]
        if id(alert) not in aliases or len(parents[key]) != 1 or key in paired:
            return
        parent = parents[key][0]
        if (not parent.get("object_id") or not parent["inspected"] or not alert["inspected"]
                or (alert["disabled"] is not None and alert["disabled"] != parent["disabled"])):
            return
        paired[key] = (alert, parent)
    for alert, parent in paired.values():
        alert.update(object_id=_digest([scope, "alerts", parent["object_id"]]), disabled=parent["disabled"])
    sources["alerts"] = {"status": "ok", "identity_scope": scope, "listed": len(alerts), "verified": len(alerts)}


def capture(results, *, dependencies=None, saved_complete=False, alerts_complete=False):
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
            elif kind == "alerts" and app != "(unassigned)":
                pending.append((key, obj))
    aliases = set()
    for key, alert in pending:
        candidates = matches[key]
        if alert["app"] != "(unassigned)":
            candidates = [app for app in candidates if app == alert["app"]]
        if not limited and len(candidates) == 1 and candidates[0] != "(unassigned)":
            if alert["app"] == "(unassigned)":
                alert.update(app=candidates[0], attribution="saved_search_exact")
            aliases.add(id(alert))

    sources = {}
    for kind, page in (dependencies or {}).items():
        original = [obj for obj in objects if obj["kind"] == kind]
        expanded = page.get("objects")
        source = sources[kind] = {"listed": len(original), "status": page["status"]}
        if expanded is None:
            continue
        if kind == "saved_searches" and saved_complete and (
                Counter(map(search_signature, original)) != Counter(map(search_signature, expanded))):
            source["status"] = "inconsistent"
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
        if kind == "alerts" and page.get("policy") == alerts.POLICY:
            source.update(policy=alerts.POLICY, listed=page.get("standard_rows"))
        if page.get("identity_scope"):
            source["identity_scope"] = page["identity_scope"]

    if alerts_complete and saved_complete and not limited and "alerts" not in sources:
        _pair_alerts(objects, aliases, sources)
    budget = MAX_REFERENCES
    for obj in objects:
        if len(obj["refs"]) > budget:
            obj.update(refs=obj["refs"][:budget], inspection="limited", inspected=False, reason="limit")
        limited |= obj.get("inspection") == "limited"
        budget -= len(obj["refs"])
    return {"objects": objects, "limited": limited, **({"sources": sources} if sources else {})}


def relationships(graph):
    lookup = defaultdict(list)
    saved_ids = defaultdict(list)
    sources = graph.get("sources", {})
    saved = sources.get("saved_searches", {})
    views = sources.get("views", {})
    scoped = (saved.get("status") == views.get("status") == "ok" and saved.get("identity_scope")
              and saved["identity_scope"] == views.get("identity_scope"))
    # Historical reports can contain the field label instead of the lookup ACL.
    objects = [dict(o, app=_app(o) or "(unassigned)") if o["kind"] == "lookups" else o
               for o in graph["objects"]]
    for obj in objects:
        lookup[obj["app"], obj["kind"], obj["name"]].append(obj)
        if scoped and obj["kind"] == "saved_searches" and obj.get("object_id"):
            saved_ids[obj["object_id"]].append(obj)
    if len(saved_ids) != saved.get("verified"):
        saved_ids.clear()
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
            if node.get("reason") in VIEW_REASONS:
                gaps.add(VIEW_REASONS[node["reason"]])
            elif not node["inspected"] and node["kind"] != "lookups":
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
                elif kind == "lookups":
                    # The ACL establishes where the file lives. A static SPL token
                    # can instead name a definition, even with an identical filename.
                    gaps.add(f"lookups · {target}")
                elif kind == "saved_searches" and node["kind"] == "views" and "bindings" in node:
                    binding = node["bindings"].get(target)
                    visible = saved_ids.get(binding, [])
                    if len(visible) == 1 and visible[0]["name"] == target:
                        origin = visible[0]["app"]
                        other.add(f"Saved search · {target} (app {origin})")
                        stack.append((visible[0], via + [f"{target} ({origin})"]))
                    else:
                        reason = {"not_visible": "not visible in this app", "ambiguous": "multiple matches"}.get(
                            binding, "visibility unverified")
                        gaps.add(f"Saved search · {target} ({reason})")
                elif node["app"] != obj["app"]:
                    # The native binding proves this search only, not its nested app context.
                    gaps.add(f"{kind} · {target} (nested app scope unverified)")
                else:
                    candidates = lookup[obj["app"], kind, target]
                    if obj["app"] == "(unassigned)" or len(candidates) != 1 or len(via) >= 5 or candidates[0] is obj:
                        gaps.add(f"{kind} · {target}")
                    else:
                        stack.append((candidates[0], via + [target]))
        rows.append({k: obj[k] for k in ("app", "kind", "name", "disabled")} |
                    ({"alert_flags": obj["alert_flags"]} if obj["kind"] == "alerts" and "alert_flags" in obj else {}) |
                    {"direct": sorted(direct), "via": {k: v for k, v in inferred.items() if k not in direct},
                     "sources": sorted(other), "gaps": sorted(gaps)})
    return rows, limited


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
        counts["scoped"] += _app(obj) not in (None, "(unassigned)")
        counts["inspected"] += obj.get("inspected") is True
    measured = alerts.summary(graph)
    if measured is not None:
        # A verified empty list is meaningful even when there are no object rows.
        coverage.setdefault("alerts", {"listed": 0, "scoped": 0, "inspected": 0})["candidates"] = measured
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
            if kind == "lookups":
                continue
            reasons = Counter(VIEW_REASONS[o["reason"]] for o in graph["objects"]
                              if o["kind"] == kind and o.get("reason") in VIEW_REASONS)
            if reasons:
                coverage[kind]["reasons"] = dict(reasons)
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
    if legacy_untyped(report):
        warnings.append("This report lacks verified index types. Run discovery again to assess quiet indexes and metrics.")
    inventory = report.get("discovered_inventory", {})
    unknown = sum(t == "unknown" for t in inventory.get("index_types", {}).values())
    if unknown:
        warnings.append(f"Activity checks excluded {unknown} indexes with no verified type.")
    lookup_step = status.get("knowledge_objects:lookups", {})
    if lookup_step.get("metadata") in ("inconsistent", "limited", "unavailable", "unverified"):
        warnings.append("Lookup file metadata could not be verified. Only the standard inventory is shown.")
    coverage, notes = inventory_coverage(graph)
    if status.get("knowledge_objects:alerts") and "candidates" not in coverage.get("alerts", {}):
        warnings.append("Alert coverage is unverified. The gateway listing can include ordinary saved searches.")
    steps = [k for k in status if k.startswith("knowledge_objects:")]
    if not steps or any(status[k].get("status") != "ok" or status[k].get("truncated") for k in steps):
        warnings.append("Knowledge object discovery was incomplete or unverified.")
    warnings.extend(notes)
    if lookup_step.get("metadata") == "ok" and "lookups" in coverage:
        coverage["lookups"]["standard"] = lookup_step.get("standard_rows")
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
