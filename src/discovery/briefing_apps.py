"""A read-only application investigation within one authorized blueprint."""

from __future__ import annotations

from collections import defaultdict
import re

from discovery_dependencies import MAX_REFS, MAX_ROWS, VIEW_REASONS
from workbench.environment import MAX_OBJECTS, MAX_REFERENCES, relationships

from .companion_objects import application_name
from .inventory_facts import recorded_total


_DEFINITIONS = ("views", "saved_searches", "macros")
_KINDS = (*_DEFINITIONS, "lookups", "data_models")
_EXAMPLES = 100
_LINKS = 12


def _obj(value):
    return value if isinstance(value, dict) else {}


def _text(value, size=160):
    if isinstance(value, str) and value.strip() and len(value) <= size and value.isprintable():
        return value
    return None


def _inspection(row):
    # Same test as report_brief.definition_coverage. An extracted reference
    # alone doesn't establish complete inspection of its parent definition.
    if row["kind"] not in _DEFINITIONS:
        return "metadata"
    if (row.get("inspected") is True and row.get("inspection", "inspected") == "inspected"
            and row.get("reason") is None):
        return "full"
    return "partial" if row.get("inspection") in ("partial", "limited") else "unknown"


def _links(graph, objects):
    """Use the workbench resolver, preserving its ambiguity and visibility rules.

    If a malformed row could change an inference, keep the listings only.
    Dropping a duplicate target could make an ambiguous reference look unique.
    """
    budget = MAX_REFERENCES
    normalized = []
    for row in objects:
        row = _obj(row)
        refs = row.get("refs")
        if (not _text(row.get("kind"), 60) or not _text(row.get("name"), 200)
                or not isinstance(refs, list) or len(refs) > min(MAX_REFS, budget)):
            return {}, True
        for pair in refs:
            if (not isinstance(pair, (tuple, list)) or len(pair) != 2
                    or not _text(pair[0], 60) or not _text(pair[1])
                    or (pair[0] == "index" and not re.fullmatch(r"[\w.:/@-]+", pair[1]))):
                return {}, True
        budget -= len(refs)
        normalized.append(dict(row, app=application_name(row) or "(unassigned)",
                               disabled=None, inspected=row.get("inspected") is True))
    try:
        rows, limited = relationships(dict(graph, objects=normalized, limited=graph.get("limited") is not False))
    except (TypeError, ValueError, KeyError, AttributeError, RecursionError):
        return {}, True
    return dict(enumerate(rows)), limited


def _consumers(app, objects, sources, verified):
    """Only count concrete, uniquely bound view-to-search links under the same saved caller."""
    if not (verified["views"] and verified["saved_searches"] and
            sources["views"]["identity_scope"] == sources["saved_searches"]["identity_scope"]):
        return []
    searches = {}
    for i, obj in enumerate(objects):
        if _obj(obj).get("kind") == "saved_searches":
            key = _text(obj.get("object_id"))
            if not key or not re.fullmatch("[a-f0-9]{64}", key) or key in searches:
                return []
            searches[key] = (i, obj)
    matches = []
    for i, view in enumerate(objects):
        if _obj(view).get("kind") != "views" or not isinstance(view.get("refs"), list):
            continue
        for ref in view["refs"][:MAX_REFS]:
            if not isinstance(ref, (list, tuple)) or len(ref) != 2 or ref[0] != "saved_searches" or not _text(ref[1]):
                continue
            target = _text(_obj(view.get("bindings")).get(ref[1]))
            if target not in searches:
                continue
            pos, search = searches[target]
            if search.get("name") == ref[1] and application_name(search) == app:
                matches.append(dict(view=_text(view.get("name"), 200) or "(unnamed)",
                                    app=application_name(view), search=ref[1],
                                    view_path=f"object_dependencies.objects[{i}]",
                                    search_path=f"object_dependencies.objects[{pos}]"))
                if len(matches) == _EXAMPLES:
                    return matches
    return matches


def _details(selected, positions, objects, links, verified_views, limit):
    counts = {kind: {"listed": 0, "inspected": 0} if kind in _DEFINITIONS else {"listed": 0}
              for kind in _KINDS}
    indexes, examples = set(), []
    truncated = len(positions) > limit
    for pos in positions:
        row = objects[pos]
        kind = row["kind"]
        state = _inspection(row)
        counts[kind]["listed"] += 1
        if state == "full":
            counts[kind]["inspected"] += 1
        evidence = links.get(pos, {})
        direct, via = evidence.get("direct", []), evidence.get("via", {})
        indexes.update(direct)
        indexes.update(via)
        truncated |= len(direct) > _LINKS or len(via) > _LINKS
        note = None
        if verified_views and kind == "views" and isinstance(row.get("reason"), str):
            note = VIEW_REASONS.get(row["reason"])
        examples.append(dict(kind=kind, name=_text(row.get("name"), 200) or "(unnamed)",
                             inspection=state, direct=direct[:_LINKS], via=dict(sorted(via.items())[:_LINKS]),
                             gaps=len(evidence["gaps"]) if evidence else None, note=note,
                             path=f"object_dependencies.objects[{pos}]"))
    # Show both sides of mixed view coverage even when the list is sampled.
    examples.sort(key=lambda o: (not (o["direct"] or o["via"]), o["name"].casefold()))
    first = {}
    for row in examples:
        first.setdefault((row["kind"], row["inspection"]), row)
    sample = list(first.values())
    sample.extend(o for o in examples if o is not first[o["kind"], o["inspection"]])
    return dict(selected, counts=counts, objects=sample[:limit], indexes=sorted(indexes)[:limit],
                truncated=truncated or len(indexes) > limit)


def application_investigation(bp: dict, app: str | None = None, *, for_reader=False) -> dict:
    """Keep installed names separate from additional object namespaces.

    Counts describe recorded, attributable dependency rows, never all objects
    in Splunk. An explicit missing selection must not select a different app.
    """
    profile = _obj(_obj(bp.get("environment_profile")).get("installed_apps"))
    items = profile.get("items")
    total = recorded_total(bp, "total_apps")
    if not isinstance(items, list) or total is None:
        items = []
    step = _obj(_obj(bp.get("discovery_step_status")).get("installed_apps"))
    limited = total != len(items) or not any(
        src.get("status") == "ok" and src.get("truncated") is False for src in (profile, step))
    apps = {}
    for pos, item in enumerate(items[:MAX_ROWS]):
        item = _obj(item)
        name = application_name({"app": item.get("name")})
        if name in (None, "(unassigned)"):
            limited = True
            continue
        if name in apps:
            limited = True
            apps[name].update(version=None, path=None, label=name)
            continue
        version = _text(item.get("version"), 80)
        if version and version.casefold() in ("unknown", "none", "null", "n/a", "-"):
            version = None
        apps[name] = dict(name=name, label=_text(item.get("label"), 200) or name,
                          version=version, installed=True, path=f"environment_profile.installed_apps.items[{pos}]")

    graph = _obj(bp.get("object_dependencies"))
    objects = graph.get("objects")
    if not isinstance(objects, list) or len(objects) > MAX_OBJECTS:
        objects = []
        limited = True
    links, incomplete = _links(graph, objects)
    limited |= incomplete
    sources = _obj(graph.get("sources"))
    verified = {}
    by_app = defaultdict(list)
    unassigned = 0
    for pos, row in enumerate(objects):
        # Alert candidates overlap saved searches and have a separate contract.
        if _obj(row).get("kind") not in _KINDS:
            continue
        name = application_name(row)
        if name in (None, "(unassigned)"):
            unassigned += 1
            continue
        apps.setdefault(name, dict(name=name, label=name, version=None, installed=False,
                                   path=f"object_dependencies.objects[{pos}]"))
        by_app[name].append(pos)
        if _inspection(row) in ("unknown", "partial") or links.get(pos, {}).get("gaps"):
            limited = True
    for kind in _KINDS:
        source = _obj(sources.get(kind))
        count = sum(_obj(r).get("kind") == kind for r in objects)
        verified[kind] = (source.get("status") == "ok" and bool(source.get("identity_scope"))
                          and type(source.get("verified")) is int and source["verified"] == count)
        limited |= not verified[kind]
    for name, row in apps.items():
        states = {_inspection(objects[i]) == "full" for i in by_app[name] if objects[i]["kind"] == "views"}
        row["mixed"] = len(states) == 2
    ordered = sorted(apps.values(), key=lambda a: (not a["installed"], a["name"].casefold()))
    if app is None and ordered:
        # Prefer a visible example where the user can inspect both a reference and a gap.
        def priority(entry):
            positions = by_app[entry["name"]]
            referenced = any(links.get(i, {}).get("direct") or links.get(i, {}).get("via") for i in positions)
            return entry["installed"] and entry["mixed"], referenced, bool(positions), entry["installed"], len(positions)

        app = max(ordered[:MAX_ROWS], key=priority)["name"]
    selected = None
    if app in apps:
        selected = _details(apps[app], by_app[app], objects, links, verified["views"],
                            MAX_OBJECTS if for_reader else _EXAMPLES)
        selected["consumers"] = _consumers(app, objects, sources, verified)
    truncated = len(ordered) > MAX_ROWS or len(items) > MAX_ROWS
    return dict(apps=ordered[:MAX_ROWS], total=len(ordered), truncated=truncated,
                matched=sum(a["installed"] and bool(by_app[a["name"]]) for a in ordered),
                versioned=sum(a["installed"] and bool(a["version"]) for a in ordered),
                mixed_count=sum(a["installed"] and a["mixed"] for a in ordered),
                unassigned=unassigned, limited=limited or bool(unassigned) or truncated, selected=selected)
