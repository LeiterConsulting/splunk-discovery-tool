"""Validate the optional Companion projection before it can replace an inventory."""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from collections import Counter

from discovery import alerts
from discovery_dependencies import project, DEPENDENCY_KINDS, MAX_REFS, MAX_ROWS, PAGE_SIZE, TOOL, VIEW_REASONS

FIELDS = {"schema_version", "offset", "kind"}
PAGE_FIELDS = {"schema_version", "principal", "kind", "offset", "total", "results"}
MAX_SECONDS = 60
REF_TYPES = {"index", "source", "sourcetype", "host", "unknown", "macros", "lookups", "saved_searches", "data_models"}


def _require(value):
    if not value:
        raise ValueError("Invalid dependency response")


def _string(value, size):
    return isinstance(value, str) and 0 < len(value) <= size and bool(value.strip()) and value.isprintable()


def _digest(parts):
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


def application_name(data):
    """Some gateways emit the literal REST field name instead of its value."""
    names = [data.get(key) for key in ("app", "eai:acl.app", "eai:appName")]
    for key in ("acl", "eai:acl"):
        if isinstance(data.get(key), dict):
            names.append(data[key].get("app"))
    present = [v for v in names if v is not None and v != ""]
    if not present:
        return None
    apps = [v for v in present if not (isinstance(v, str) and v.strip().lower() in ("eai:appname", "eai:acl.app"))]
    if apps and _string(apps[0], 160) and all(a == apps[0] for a in apps):
        return apps[0]
    return "(unassigned)"


def _metadata(kind, row, seen):
    _require(isinstance(row, dict) and _string(row.get("name"), 200))
    if kind == "indexes":
        _require(set(row) == {"name", "disabled", "datatype", "totalEventCount"})
        _require(row["datatype"] in ("event", "metric", "unknown") and type(row["disabled"]) is bool)
        count = row["totalEventCount"]
        _require(count is None or (row["datatype"] == "event" and type(count) is int and count >= 0))
        key = row["name"]
    else:
        _require(kind == "lookup_files" and set(row) == {"name", "key", "app"})
        _require(application_name(row) not in (None, "(unassigned)"))
        key = row["key"]
        _require(isinstance(key, str) and re.fullmatch("[a-f0-9]{64}", key))
    _require(key not in seen)
    seen.add(key)
    return {k: v for k, v in row.items() if k != "key" and v is not None}


def _covers(kind, rows, expanded):
    if kind == "lookup_files":
        names = Counter(r["name"] for r in expanded)
        pairs = Counter((r["name"], r["app"]) for r in expanded)
        known = Counter((r["name"], r["app"]) for r in rows if r["app"] != "(unassigned)")
        return not (Counter(r["name"] for r in rows) - names or known - pairs)
    actual = {r["name"]: r for r in expanded}
    for row in rows:
        match = actual.get(row["name"])
        if not match or row["datatype"] not in ("unknown", match["datatype"]):
            return False
        if "disabled" in row and str(row["disabled"]).lower() not in (
                ("true", "1") if match["disabled"] else ("false", "0")):
            return False
    return len({r["name"] for r in rows}) == len(rows)


async def inventory(engine, kind, outcome, principal=None):
    """Replace the whole inventory only after verifying every page and the standard subset."""
    rows = []
    for raw in outcome.rows:
        name = raw.get("title") or raw.get("name")
        if kind == "lookup_files":
            rows.append({"name": raw.get("name") or name, "app": application_name(raw) or "(unassigned)"})
        else:
            datatype = str(raw.get("datatype", "")).lower()
            row = {**raw, "name": name, "datatype": datatype if datatype in ("event", "metric") else "unknown"}
            if row["datatype"] != "event":
                row.pop("totalEventCount", None)
            rows.append(row)
    page = (await collect(engine, kinds=(kind,), principal=principal)).get(kind, {})
    step = engine._step_status[outcome.name]
    step["metadata"] = page.get("status", "unsupported")
    expanded = page.get("objects")
    if expanded is None:
        return rows
    if not _covers(kind, rows, expanded):
        step["metadata"] = "inconsistent"
        return rows
    if kind == "lookup_files":
        # Keep caller-bound identities only in the dependency graph. Never
        # add them to the finding ledger, raw inventory or model inputs.
        if hasattr(engine, "dependency_inventory"):
            engine.dependency_inventory["lookups"] = {**page, "objects": [
                dict(row, kind="lookups", inspected=False, inspection="metadata", disabled=None, refs=[])
                for row in expanded
            ]}
        expanded = [{"name": r["name"], "app": r["app"]} for r in expanded]
    if kind == "indexes":
        original = {r["name"]: r for r in rows}
        expanded = [{**original.get(r["name"], {}), **r} for r in expanded]
    step.update(rows=len(expanded), standard_rows=len(rows), metadata_tool=TOOL, row_limit=MAX_ROWS,
                truncated=False, rows_confirmed=page["status"] == "ok")
    outcome.truncated = False
    return expanded


def _object(kind, item, seen, scope):
    fields = {"app", "name", "key", "state", "refs", "disabled"}
    if kind == "view_bindings":
        fields.add("bindings")
    if kind in ("view_details", "view_bindings"):
        fields.add("reason")
        kind = "views"
    elif kind == "saved_search_details":
        fields.add("alert_flags")
        kind = "saved_searches"
    _require(isinstance(item, dict) and set(item) == fields)
    if "alert_flags" in fields:
        _require(alerts.valid_flags(item["alert_flags"]) and type(item["disabled"]) is bool)
    key = item["key"]
    _require(isinstance(key, str) and re.fullmatch("[a-f0-9]{64}", key) and key not in seen)
    seen.add(key)
    _require(_string(item["app"], 160) and item["app"] != "(unassigned)" and _string(item["name"], 200))
    _require(item["disabled"] is None or type(item["disabled"]) is bool)
    state, refs = item["state"], item["refs"]
    _require(state in ("inspected", "limited", "partial", "unavailable"))
    if "reason" in item:
        reason = item["reason"]
        _require(reason is None if state == "inspected" else reason in VIEW_REASONS)
        _require((reason == "limit") == (state == "limited"))
        _require((reason in ("view_shell", "no_search", "missing")) == (state == "unavailable"))
    _require(isinstance(refs, list) and len(refs) <= MAX_REFS and (state != "unavailable" or not refs))
    for pair in refs:
        _require(isinstance(pair, list) and len(pair) == 2 and pair[0] in REF_TYPES and _string(pair[1], 160))
        if pair[0] == "unknown":
            _require(pair[1] == "dynamic scope")
        elif pair[0] == "macros":
            _require(re.fullmatch(r"[\w.:-]+(?:\([1-9][0-9]*\))?", pair[1]))
        elif pair[0] in ("index", "host", "source", "sourcetype"):
            _require(re.fullmatch(r"[\w.:/@-]+", pair[1]))
    bindings = {}
    if "bindings" in fields:
        raw = item["bindings"]
        _require(scope and isinstance(raw, dict) and set(raw) == {name for k, name in refs if k == "saved_searches"})
        for name, target in raw.items():
            _require(isinstance(target, str))
            if target in ("unverified", "not_visible", "ambiguous"):
                bindings[name] = target
            else:
                _require(re.fullmatch("[a-f0-9]{64}", target))
                bindings[name] = _digest([scope, "saved_searches", target])
    return {"kind": kind, "app": item["app"], "name": item["name"], "refs": refs,
            **({"bindings": bindings} if bindings else {}),
            **({"object_id": _digest([scope, kind, key])} if scope else {}),
            **({"alert_flags": item["alert_flags"]} if "alert_flags" in fields else {}),
            **({"reason": item["reason"]} if item.get("reason") else {}),
            "disabled": item["disabled"], "inspected": state == "inspected", "inspection": state}


def _unwrap(page):
    """Accept exactly one REST reply, including the gateway's results wrapper.

    DiscoveryEngine can also promote the only result's fields to the outer dict.
    Reject conflicting promoted fields, extra messages and partial replies.
    """
    _require(isinstance(page, dict))
    if "content" in page:
        _require(set(page) == {"status_code", "content"} and page["status_code"] == 200)
        page = page["content"]
        if isinstance(page, str):
            page = json.loads(page)
        _require(isinstance(page, dict))
    rows = page.get("results")
    _require(isinstance(rows, list))
    if len(rows) == 1 and isinstance(rows[0], dict):
        inner = rows[0]
        if set(inner) == PAGE_FIELDS:
            # Splunk MCP counts the one REST response here, not the objects
            # inside it. Check the outer count independently of native paging.
            if "truncated" in page or "total_rows" in page:
                _require(page.get("truncated") is False)
                _require(type(page.get("total_rows")) is int and page["total_rows"] == 1)
            _require(all(key in {"results", "truncated", "total_rows"} or (key in inner and value == inner[key])
                         for key, value in page.items()))
            return inner
        _require(all(key in PAGE_FIELDS or (key in inner and value == inner[key]) for key, value in page.items()))
    else:
        _require(set(page) == PAGE_FIELDS)
    return page


async def _read_kind(call, expired, principal, kind, scope=None):
    objects, seen = [], set()
    total = None
    for offset in range(0, MAX_ROWS, PAGE_SIZE):
        if expired():
            return {"status": "limited"}
        page = await call(TOOL, {"schema_version": "1", "kind": kind, "offset": str(offset)})
        page = _unwrap(page)
        _require(page["schema_version"] == "1" and page["principal"] == principal and page["kind"] == kind)
        _require(type(page["offset"]) is int and page["offset"] == offset)
        _require(type(page["total"]) is int and page["total"] >= 0)
        if total is None:
            total = page["total"]
            if total > MAX_ROWS:
                return {"status": "limited"}
        _require(total == page["total"] and isinstance(page["results"], list))
        _require(len(page["results"]) == min(PAGE_SIZE, total - offset))
        for row in page["results"]:
            if kind in ("indexes", "lookup_files"):
                obj = _metadata(kind, row, seen)
                if kind == "lookup_files" and scope:
                    obj["object_id"] = _digest([scope, "lookups", row["key"]])
            else:
                obj = _object(kind, row, seen, scope)
            objects.append(obj)
        if len(objects) == total:
            return {"status": "ok", "objects": objects, **({"identity_scope": scope} if scope else {})}
    return {"status": "limited"}


async def collect(engine, *, kinds=DEPENDENCY_KINDS, principal=None, detailed_views=False):
    if TOOL not in (getattr(engine, "_available_tools", None) or ()):
        return {}
    if principal is None:
        principal = getattr(getattr(engine, "environment_overview", None), "authenticated_user", "")
    schema = engine._schema_for(TOOL)
    props = schema.get("properties") if isinstance(schema, dict) else None
    required = schema.get("required") if isinstance(schema, dict) else None
    if (not getattr(engine, "verify_ssl", False) or not str(getattr(engine, "mcp_url", "")).startswith("https://")
            or not _string(principal, 256) or "splunk_get_user_info" not in engine._available_tools
            or not isinstance(props, dict) or set(props) != FIELDS
            or not all(isinstance(field, dict) and field.get("type") == "string" for field in props.values())
            or not isinstance(required, list) or len(required) != len(FIELDS)
            or not all(field in required for field in FIELDS)):
        return {k: {"status": "unverified"} for k in kinds}
    inventory = {}
    # Namespace the native owner-aware key. Never persist the gateway key or
    # expose a cross-endpoint identifier in analyst results.
    scope = _digest(["companion-v1", str(engine.mcp_url), principal])
    end = time.monotonic() + MAX_SECONDS
    started = getattr(engine, "_mcp_phase_started_at", None)
    if started is not None and engine.mcp_deadline_seconds:
        end = min(end, started + engine.mcp_deadline_seconds)

    async def read(kind):
        try:
            # One page at a time, after the ordinary discovery tasks have completed.
            return await asyncio.wait_for(
                _read_kind(engine._cached_mcp_call, engine._deadline_exceeded, principal, kind, scope),
                timeout=max(0, end - time.monotonic()),
            )
        except asyncio.TimeoutError:
            return {"status": "limited"}
        except Exception:
            # Don't copy upstream errors or partial pages to the report or the model.
            return {"status": "unavailable"}

    for kind in kinds:
        # Older versions only support the original view shape. Always
        # verify the fallback from page zero under the same total deadline.
        if detailed_views and kind == "views":
            details = await read("view_bindings")
            if details["status"] == "unavailable":
                details = await read("view_details")
            if details["status"] != "unavailable":
                inventory[kind] = details
                continue
        inventory[kind] = await read(kind)
    return inventory


def search_signature(obj):
    return (obj["app"], obj["name"], obj["disabled"], obj["inspected"], tuple(sorted(map(tuple, obj["refs"]))))


def _standard_signature(row):
    state, refs = project("saved_searches", row)
    disabled = {"1": True, "true": True, "0": False, "false": False}.get(str(row.get("disabled")).lower())
    return search_signature({"app": application_name(row), "name": row.get("name") or row.get("title"),
                             "disabled": disabled, "inspected": state == "inspected", "refs": refs})


async def alert_inventory(engine, outcome):
    """Use the full saved-search projection, never a union of incompatible gateway filters."""
    step = engine._step_status[outcome.name]
    saved = engine._step_status.get("knowledge_objects:saved_searches", {})
    if saved.get("status") != "ok" or "saved_searches" not in engine._inventory:
        step["metadata"] = "unverified"
        return None
    page = (await collect(engine, kinds=("saved_search_details",))).get("saved_search_details", {})
    step["metadata"] = page.get("status", "unsupported")
    if page.get("status") != "ok" or not page.get("identity_scope"):
        return None
    standard = Counter(map(_standard_signature, engine._inventory["saved_searches"]))
    projected = Counter(map(search_signature, page["objects"]))
    if standard - projected or (not saved.get("truncated") and projected != standard):
        step["metadata"] = "inconsistent"
        return None

    scope = page["identity_scope"]
    searches, candidates, rows = [], [], []
    for item in page["objects"]:
        parent = dict(item)
        flags = parent.pop("alert_flags")
        searches.append(parent)
        if not alerts.is_candidate(flags):
            continue
        # Derive the alias from the verified parent even for duplicate app/name pairs.
        candidates.append(dict(item, kind="alerts", object_id=_digest([scope, "alerts", parent["object_id"]])))
        rows.append({k: item[k] for k in ("app", "name", "disabled", "alert_flags")})
    standard_rows = len(outcome.rows) if outcome.status == "ok" else None
    engine.dependency_inventory["saved_searches"] = dict(page, objects=searches)
    engine.dependency_inventory["alerts"] = dict(page, objects=candidates, policy=alerts.POLICY,
                                                  standard_rows=standard_rows)
    step.update(standard_status=outcome.status, standard_rows=standard_rows, standard_truncated=outcome.truncated,
                policy=alerts.POLICY, status="ok", tool=TOOL, rows=len(rows), row_limit=MAX_ROWS,
                truncated=False, error="", saved_searches=len(searches))
    return rows
