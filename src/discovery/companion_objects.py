"""Validate the optional Companion projection before it can replace an inventory."""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time

from discovery_dependencies import DEPENDENCY_KINDS, MAX_REFS, MAX_ROWS, PAGE_SIZE, TOOL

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


def _object(kind, item, seen, scope):
    _require(isinstance(item, dict) and set(item) == {"app", "name", "key", "state", "refs", "disabled"})
    key = item["key"]
    _require(isinstance(key, str) and re.fullmatch("[a-f0-9]{64}", key) and key not in seen)
    seen.add(key)
    _require(_string(item["app"], 160) and item["app"] != "(unassigned)" and _string(item["name"], 200))
    _require(item["disabled"] is None or type(item["disabled"]) is bool)
    state, refs = item["state"], item["refs"]
    _require(state in ("inspected", "limited", "partial", "unavailable"))
    _require(isinstance(refs, list) and len(refs) <= MAX_REFS and (state != "unavailable" or not refs))
    for pair in refs:
        _require(isinstance(pair, list) and len(pair) == 2 and pair[0] in REF_TYPES and _string(pair[1], 160))
        if pair[0] == "unknown":
            _require(pair[1] == "dynamic scope")
        elif pair[0] == "macros":
            _require(re.fullmatch(r"[\w.:-]+(?:\([1-9][0-9]*\))?", pair[1]))
        elif pair[0] in ("index", "host", "source", "sourcetype"):
            _require(re.fullmatch(r"[\w.:/@-]+", pair[1]))
    return {"kind": kind, "app": item["app"], "name": item["name"], "refs": refs,
            **({"object_id": _digest([scope, kind, key])} if scope else {}),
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
        objects.extend(_object(kind, row, seen, scope) for row in page["results"])
        if len(objects) == total:
            return {"status": "ok", "objects": objects, **({"identity_scope": scope} if scope else {})}
    return {"status": "limited"}


async def collect(engine):
    if TOOL not in engine._available_tools:
        return {}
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
        return {k: {"status": "unverified"} for k in DEPENDENCY_KINDS}
    inventory = {}
    # Namespace the native owner-aware key. Never persist the gateway key or
    # expose a cross-endpoint identifier in analyst results.
    scope = _digest(["companion-v1", str(engine.mcp_url), principal])
    end = time.monotonic() + MAX_SECONDS
    started = getattr(engine, "_mcp_phase_started_at", None)
    if started is not None and engine.mcp_deadline_seconds:
        end = min(end, started + engine.mcp_deadline_seconds)
    for kind in DEPENDENCY_KINDS:
        try:
            # One page at a time, after the ordinary discovery tasks have completed.
            inventory[kind] = await asyncio.wait_for(
                _read_kind(engine._cached_mcp_call, engine._deadline_exceeded, principal, kind, scope),
                timeout=max(0, end - time.monotonic()),
            )
        except asyncio.TimeoutError:
            inventory[kind] = {"status": "limited"}
        except Exception:
            # Don't copy upstream errors or partial pages to the report or the model.
            inventory[kind] = {"status": "unavailable"}
    return inventory
