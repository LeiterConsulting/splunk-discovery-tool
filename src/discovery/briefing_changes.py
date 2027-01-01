"""Compare recorded fields in two authorized blueprints. No I/O or live lookups."""
from collections import Counter
import re

from discovery_dependencies import MAX_REFS, MAX_ROWS
from workbench.environment import MAX_OBJECTS

from . import alerts
from .briefing_apps import _inspection, _obj, _text
from .companion_objects import _digest, application_name, REF_TYPES
from .inventory_facts import recorded_total


LABELS = {"apps": "Apps & versions", "platform": "Splunk version", "views": "Dashboards & views",
          "saved_searches": "Saved searches", "macros": "Macros", "alerts": "Alert candidates"}
STATES = ("changed", "earlier_only", "later_only", "coverage", "same")
ID = re.compile("[a-f0-9]{64}")
APP_PATH = "environment_profile.installed_apps"
GRAPH = "object_dependencies"


def _source_path(bp, *paths):
    for path in paths:
        node = bp
        for part in path.split("."):
            if part not in _obj(node):
                break
            node = node[part]
        else:
            return path
    return None


def _group(kind, paths, rows=(), reason=""):
    counts = Counter(row["state"] for row in rows)
    return dict(kind=kind, label=LABELS[kind], paths=paths, reason=reason,
                counts={state: counts[state] for state in STATES},
                rows=sorted(rows, key=lambda r: (STATES.index(r["state"]), r["app"].casefold(), r["name"].casefold())))


def _record(name, paths, app=""):
    return dict(name=name, app=app, paths=paths, changes=[], gaps=[])


def _finish(row):
    row["state"] = "changed" if row["changes"] else "coverage" if row["gaps"] else "same"
    return row


def _field(row, field, values, missing):
    a, b = values
    if field == "Version":
        row["versions"] = values
    if a is None or b is None:
        side = "both reports" if a is b else "the earlier report" if a is None else "the later report"
        row["gaps"].append(f"{missing} in {side}.")
    elif a != b:
        row["changes"].append(dict(field=field, before=a, after=b))


def _scope(pair):
    roles, users = [], []
    for bp in pair:
        overview = _obj(bp.get("overview"))
        user = _text(overview.get("authenticated_user"), 256)
        values = overview.get("authenticated_user_roles")
        if (not user or user.casefold() in {"unknown", "(unknown)", "n/a"} or not isinstance(values, list)
                or not values or not all(_text(r) for r in values)):
            return "The collecting account or its roles were not verified in both reports."
        roles.append(set(values))
        users.append(user)
    if users[0] != users[1] or roles[0] != roles[1]:
        return "The collecting account or its roles differ. Compare runs with the same access."
    return ""


def _complete(receipt):
    return (receipt.get("status") == "ok" and receipt.get("truncated") is False
            and receipt.get("partial", False) is False and receipt.get("rows_confirmed", True) is True
            and not receipt.get("error"))


def _platform(pair, reason):
    paths = [_source_path(bp, "overview.splunk_version", "environment_profile.splunk_version",
                          "discovery_step_status.platform_info", "overview") for bp in pair]
    steps = [_obj(_obj(bp.get("discovery_step_status")).get("platform_info")) for bp in pair]
    if not all(_complete(s) and type(s.get("rows")) is int and s["rows"] == 1 for s in steps):
        reason = reason or "Platform collection was incomplete. Verify both server information records."
    if not steps[0].get("tool") or steps[0].get("tool") != steps[1].get("tool"):
        reason = reason or "The platform collection methods differ or are unknown."
    if reason:
        return _group("platform", paths, reason=reason)
    row = _record("Splunk", [_source_path(bp, "overview", "environment_profile") for bp in pair])
    for field, label, pattern in (("splunk_version", "Version", r"[0-9]+(?:\.[0-9]+){1,5}(?:[-+][A-Za-z0-9.-]+)?"),
                                  ("splunk_build", "Build", r"[A-Za-z0-9.-]+")):
        values = []
        for bp in pair:
            found = {_text(_obj(bp.get(key)).get(field), 64) for key in ("overview", "environment_profile")}
            found = {v for v in found if v and v.casefold() not in {"unknown", "none", "null", "-"}}
            value = next(iter(found)) if len(found) == 1 else None
            values.append(value if value and re.fullmatch(pattern, value) else None)
        _field(row, label, values, f"{label} missing or inconsistent")
    return _group("platform", paths, [_finish(row)])


def _version(item):
    value = _text(item.get("version"), 80)
    return value if value and value.casefold().strip() not in {"unknown", "none", "null", "n/a", "-", "unavailable"} else None


def _one_sided(row, later):
    row["state"] = "later_only" if later else "earlier_only"
    row["gaps"].append("Only one report lists this identity. Check visibility, ownership and naming before inferring an addition or removal.")
    return row


def _boolean(value, yes="Yes", no="No"):
    return (yes if value else no) if type(value) is bool else None


def _apps(pair, reason):
    paths = [_source_path(bp, APP_PATH, "discovery_step_status.installed_apps", "overview") for bp in pair]
    listings, methods = [], []
    for bp in pair:
        source = _obj(_obj(bp.get("environment_profile")).get("installed_apps"))
        step = _obj(_obj(bp.get("discovery_step_status")).get("installed_apps"))
        items = source.get("items")
        if (not _complete(source) or not _complete(step) or not isinstance(items, list) or len(items) > MAX_ROWS
                or type(step.get("rows")) is not int or step["rows"] != len(items)
                or recorded_total(bp, "total_apps") != len(items)):
            return _group("apps", paths, reason=reason or "App listings are incomplete or disagree with their recorded counts.")
        method = _text(source.get("tool"))
        if not method or method != step.get("tool"):
            reason = reason or "The saved app collection method is unverified."
        methods.append((method, source.get("fallback", "")))
        listing = {}
        for pos, item in enumerate(items):
            name = _text(_obj(item).get("name"), 256)
            if not name or name != name.strip():
                return _group("apps", paths, reason=reason or "An app identity is missing or ambiguous.")
            listing[name] = (item, f"{APP_PATH}.items[{pos}]")
        if len(set(n.casefold() for n in listing)) != len(items):
            return _group("apps", paths, reason=reason or "Multiple installed entries share an app name.")
        listings.append(listing)
    if methods[0] != methods[1]:
        reason = reason or "App listings used different collection methods."
    if reason:
        return _group("apps", paths, reason=reason)
    rows = []
    for name in listings[0].keys() | listings[1].keys():
        entries = [listing.get(name, (None, None)) for listing in listings]
        row = _record(name, [path for _, path in entries])
        values = [v for v, _ in entries]
        if None in values:
            rows.append(_one_sided(row, values[0] is None))
            continue
        _field(row, "Version", [_version(v) for v in values], "Version unavailable")
        # The app collector historically normalized a missing disabled flag to False.
        if any(v.get("visible") is not None for v in values):
            _field(row, "Visibility", [_boolean(v.get("visible"), "Visible", "Hidden") for v in values],
                   "Visibility unknown")
        rows.append(_finish(row))
    return _group("apps", paths, rows)


def _inventory(graph, kind):
    """A standard listing and a Companion receipt count different populations."""
    source = _obj(_obj(graph.get("sources")).get(kind))
    scope = source.get("identity_scope")
    objects = graph.get("objects")
    if (graph.get("limited") is not False or not isinstance(objects, list) or len(objects) > MAX_OBJECTS
            or source.get("status") != "ok" or source.get("truncated", False) is not False
            or source.get("partial", False) is not False or source.get("rows_confirmed", True) is not True
            or not ID.fullmatch(_text(scope) or "") or type(source.get("verified")) is not int):
        return None
    rows = {}
    for pos, obj in enumerate(objects):
        if not isinstance(obj, dict) or not _text(obj.get("kind")):
            return None
        if obj["kind"] != kind:
            continue
        key = _text(obj.get("object_id"))
        if (not key or not ID.fullmatch(key) or key in rows or not _text(obj.get("name"), 200)
                or application_name(obj) in (None, "(unassigned)")):
            return None
        rows[key] = (obj, f"{GRAPH}.objects[{pos}]")
    if len(rows) == source["verified"] <= MAX_ROWS:
        return scope, rows
    return None


def _valid_alerts(graph, catalog, searches):
    if not catalog or not searches or catalog[0] != searches[0] or alerts.summary(graph) is None:
        return False
    parents = {_digest([catalog[0], "alerts", key]): obj for key, (obj, _) in searches[1].items()}
    for key, (obj, _) in catalog[1].items():
        parent = parents.get(key)
        if not parent or any(obj.get(k) != parent.get(k) for k in ("name", "app", "disabled")):
            return False
    return True


def _refs(obj):
    refs = obj.get("refs")
    if _inspection(obj) != "full" or not isinstance(refs, list) or len(refs) > MAX_REFS:
        return None
    result = set()
    for ref in refs:
        if (not isinstance(ref, list) or len(ref) != 2 or not _text(ref[0]) or ref[0] not in REF_TYPES
                or ref[0] == "unknown" or not _text(ref[1], 160)):
            return None
        result.add(tuple(ref))
    return result


def _reference_text(refs):
    sample = [f"{k.replace('_', ' ')} · {name}" for k, name in sorted(refs)[:3]]
    if len(refs) > 3:
        sample.append(f"and {len(refs) - 3} more")
    return ", ".join(sample) or "None"


def _compare_definitions(row, values, searches, scope):
    refs = [_refs(o) for o in values]
    if None in refs:
        sides = [("fully inspected" if r is not None else "unresolved scope" if _inspection(obj) == "full"
                  else "partial inspection" if _inspection(obj) == "partial" else "inspection unconfirmed")
                 for r, obj in zip(refs, values)]
        row["gaps"].append(f"Definition references · earlier {sides[0]}, later {sides[1]}.")
        return
    a, b = refs
    if a != b:
        _field(row, "Distinct references", [_reference_text(a-b), _reference_text(b-a)], "")
    if values[0]["kind"] != "views":
        return
    # Saved bindings were added after reference extraction. Their appearance alone
    # cannot establish a changed dashboard or a saved-search reassignment.
    names = [{v for k, v in links if k == "saved_searches"} for links in refs]
    targets = []
    for obj, expected, catalog in zip(values, names, searches):
        bindings = obj.get("bindings", {})
        if (not isinstance(bindings, dict) or set(bindings) != expected or
                (expected and (not catalog or catalog[0] != scope or any(
                    not ID.fullmatch(_text(key) or "") or key not in catalog[1] or
                    catalog[1][key][0]["name"] != name for name, key in bindings.items())))):
            targets.append(None)
        else:
            targets.append(bindings)
    if None in targets:
        statuses = ["unverified" if t is None else "verified" if t else "not applicable" for t in targets]
        row["gaps"].append(f"Saved-search bindings · earlier {statuses[0]}, later {statuses[1]}. Check the targets in Splunk.")
        return
    for name in sorted(names[0] & names[1]):
        old, new = [side[name] for side in targets]
        if old != new:
            # Two owner-specific targets can share the same namespace and name.
            apps = [application_name(s[1][k][0]) for s, k in zip(searches, (old, new))]
            labels = [f"{app} · {name}" for app in apps]
            if apps[0] == apps[1]:
                labels = [f"{v} ({suffix} identity)" for v, suffix in zip(labels, ("earlier", "different"))]
            _field(row, "Bound saved search", labels, "")


def _objects(pair, inventories, kind, reason):
    paths = [_source_path(bp, f"{GRAPH}.sources.{kind}", GRAPH, "discovery_step_status.knowledge_objects:" + kind,
                          "overview") for bp in pair]
    catalogs = [inv[kind] for inv in inventories]
    searches = [inv["saved_searches"] for inv in inventories]
    if kind == "alerts" and not all(_valid_alerts(bp.get(GRAPH), catalog, search)
                                    for bp, catalog, search in zip(pair, catalogs, searches)):
        reason = reason or "Alert rules or parent search coverage are unverified. Use two reports with the same normalized alert policy."
    if not all(catalogs):
        reason = reason or "Collection or object identities are incomplete. Check both Companion receipts and collect a comparable pair."
    elif catalogs[0][0] != catalogs[1][0]:
        reason = reason or "The object identity scopes differ. Check the connection and the collecting account."
    if reason:
        return _group(kind, paths, reason=reason)
    (scope, before), (_, after) = catalogs
    rows = []
    for key in sorted(before.keys() | after.keys()):
        entries = [mapping.get(key, (None, None)) for mapping in (before, after)]
        old, new = [o for o, _ in entries]
        obj = old or new
        row = _record(obj["name"], [p for _, p in entries], application_name(obj))
        if old is None or new is None:
            rows.append(_one_sided(row, old is None))
            continue
        if (application_name(old), old["name"]) != (application_name(new), new["name"]):
            return _group(kind, paths, reason="An object identity has conflicting names or apps. Recheck the original listings.")
        _field(row, "Disabled", [_boolean(o.get("disabled")) for o in (old, new)], "Disabled state unknown")
        if kind == "alerts":
            for flag, label in (("scheduled", "Scheduled"), ("tracked", "Tracked"),
                                ("condition", "Condition present"), ("threshold", "Threshold present")):
                _field(row, label, [_boolean(o["alert_flags"][flag]) for o in (old, new)], "")
        else:
            _compare_definitions(row, (old, new), searches, scope)
        rows.append(_finish(row))
    return _group(kind, paths, rows)


def compare_environment(earlier: dict, later: dict) -> dict:
    """Caller authorizes and orders two distinct registered snapshots from the same workspace."""
    pair = (earlier, later)
    reason = _scope(pair)
    # Legacy graph-only reports can carry their own endpoint-and-caller identity.
    # It applies exclusively to objects, never to the platform or installed apps.
    graph_reason = "" if all(not {"authenticated_user", "authenticated_user_roles"}.intersection(
        _obj(bp.get("overview"))) for bp in pair) else reason
    kinds = ("views", "saved_searches", "macros", "alerts")
    inventories = [{k: _inventory(_obj(bp.get(GRAPH)), k) for k in kinds} for bp in pair]
    return dict(groups=[_apps(pair, reason), _platform(pair, reason),
                        *(_objects(pair, inventories, k, graph_reason) for k in kinds)])
