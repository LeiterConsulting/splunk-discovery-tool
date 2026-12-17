"""Discovery's bounded Index Freshness pilot. No model, generic MCP adapter or free-form SPL."""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone

from cryptography.fernet import InvalidToken

from capabilities.tools.freshness_store import TTL_SECONDS
from capabilities.connection_support import evaluate_connection_support
from capabilities.tools.dashboards import USER_INFO_TOOL, call_tool, parse_splunk_username

NAME = "index_freshness"
TEMPLATE = "index-event-activity@1"
MANIFEST = {
    "id": "index-freshness",
    "version": "1.0.0",
    "label": "Index Freshness",
    "description": "Check the latest event time and event count for one local Splunk index.",
    "inputs": {
        "index": {"label": "Event index", "source": "list_event_indexes"},
        "hours": {"label": "Search window", "choices": [1, 6, 24]},
        "threshold_minutes": {"label": "Age threshold in minutes", "optional": True},
    },
    "steps": ["Check access", "Search Splunk", "Verify evidence"],
    "limits": {"runtime_seconds": 45, "wait_seconds": 60, "searches": 1, "rows": 1},
}
PREFIX = "discovery_companion_lab_"
CAPS = PREFIX + "get_capabilities"
INDEXES = PREFIX + MANIFEST["inputs"]["index"]["source"]
START = PREFIX + "start_index_freshness"
STATUS = PREFIX + "get_index_freshness_status"
CANCEL = PREFIX + "cancel_index_freshness"
KEY = {"schema_version", "request_id"}
TOOLS = {
    CAPS: set(),
    INDEXES: {"schema_version"},
    START: KEY | {"index", "earliest_utc", "latest_utc", "max_runtime_seconds"},
    STATUS: KEY,
    CANCEL: KEY,
}
TOOL_NAMES = frozenset(TOOLS)
INDEX = re.compile(r"[a-z0-9_][a-z0-9_-]{0,79}")
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z")
ERRORS = {
    "storage": "Could not save or read the recovery record. Check Discovery storage before starting another run.",
    "native_tls": "Ask the Splunk operator to verify the Companion’s local management certificate settings.",
    "unavailable": "Could not reach Discovery Companion. Check the connection and try again.",
    "invalid_receipt": "Splunk returned evidence that could not be verified. No result is available.",
    "tls": "Use HTTPS with certificate verification to run Index Freshness.",
    "identity": "The Splunk user could not be verified. Check the assigned MCP connection.",
    "changed": "The connection, account or run changed. Check availability again.",
    "expired": "This run has expired. Check the original job in Splunk.",
    "invalid_inputs": "Select an approved index and window. An optional whole-minute threshold must fit the window.",
    "pilot_capacity": "The pilot has reached its request limit. Ask the Splunk operator to check capacity.",
    "permission_denied": "This Splunk user cannot run Index Freshness.",
    "pilot_disabled": "The Splunk operator has disabled this pilot.",
    "request_conflict": "Splunk already has a different request under this ID. No new search was sent.",
    "incompatible": "The Companion contract does not match Index Freshness v1.",
    "incomplete": "Splunk could not verify complete coverage. No count or freshness judgment is available.",
    "access_scope_changed": "Index access changed during the search. Check availability again.",
    "search_finalized": "Splunk stopped the search early. Try a shorter window.",
    "search_failed": "The native search failed. Check the job in Splunk.",
}


class FreshnessError(Exception):
    def __init__(self, code):
        self.code = code if code in ERRORS else "unavailable"
        super().__init__(ERRORS[self.code])


def require(condition, code="invalid_receipt"):
    if not condition:
        raise FreshnessError(code)


def check_schema(name, schema):
    if name not in TOOLS:
        return None
    expected = TOOLS[name]
    props = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict) or schema.get("type") != "object" or set(props) != expected:
        return "has unexpected arguments"
    required = schema.get("required", [])
    if (not isinstance(required, list) or len(required) != len(expected)
            or any(key not in required for key in expected)
            or any(not isinstance(spec, dict) or spec.get("type") != "string" for spec in props.values())):
        return "does not require the v1 string arguments"
    return None


def _record(value):
    require(isinstance(value, dict))
    return value


def _matches(actual, expected):
    # JSON true and 1 compare equal in Python. Evidence must match in both type and value.
    require(set(_record(actual)) == set(expected))
    require(all(type(actual[key]) is type(value) and actual[key] == value for key, value in expected.items()))


def receipt(reply, principal):
    require(reply.get("http_status") == 200, "unavailable")
    body = _record(reply.get("body"))
    require(body.get("error") is None)
    result = _record(body.get("result"))
    if result.get("isError") is True:
        items = result.get("content")
        for item in items if isinstance(items, list) else []:
            try:
                code = json.loads(item["text"])["code"]
            except (KeyError, ValueError, TypeError):
                continue
            if isinstance(code, str) and code in ERRORS:
                raise FreshnessError(code)
        raise FreshnessError("unavailable")
    require(result.get("isError", False) is False)
    envelope = _record(result.get("structuredContent"))
    rows = envelope.get("results")
    require(envelope.get("truncated") is False and type(envelope.get("total_rows")) is int
            and envelope["total_rows"] == 1 and isinstance(rows, list) and len(rows) == 1)
    row = _record(rows[0])
    require(row.get("schema_version") == "1")
    require(row.get("principal") == principal, "identity")
    return row


def _utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _timestamp(value):
    require(isinstance(value, str) and TIMESTAMP.fullmatch(value))
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise FreshnessError("invalid_receipt") from None


def verify_complete(row, args, principal, threshold):
    _matches(row.get("scope"), {"splunk_principal": principal, "job_owner": principal,
                                "index": args["index"], "template": TEMPLATE})
    _matches(row.get("bounds"), {
        "earliest_utc": args["earliest_utc"], "latest_utc": args["latest_utc"], "mode": "historical",
        "server_max_runtime_seconds": int(args["max_runtime_seconds"]), "runtime_limit_source": "job_max_time",
        "sampled": False, "allow_partial_results": False,
    })
    _matches(row.get("completion"), {
        "dispatch_state": "DONE", "is_done": True, "is_failed": False, "is_finalized": False,
        "coverage": "complete", "limit_hit": False,
    })
    result = _record(row.get("result"))
    count, latest = result.get("event_count"), result.get("latest_event_at")
    require(type(count) is int and 0 <= count < 2**53)
    _matches(result, {"source": "final", "total_rows": 1, "event_count": count, "latest_event_at": latest})
    age, finding = None, "empty"
    if count == 0:
        require(latest is None)
    else:
        at, end = _timestamp(latest), _timestamp(args["latest_utc"])
        require(_timestamp(args["earliest_utc"]) <= at < end)
        age = math.ceil((end - at).total_seconds())
        finding = "observed" if threshold is None else ("within_threshold" if age <= threshold * 60 else "over_threshold")
    return {
        "result": result, "finding": finding, "age_seconds": age, "threshold_minutes": threshold,
        "evidence": {key: row[key] for key in ("scope", "bounds", "completion", "job_ref", "request_id")},
    }


class Freshness:
    """Bind an immutable run to the requester before the first Start can leave Discovery."""

    def __init__(self, mcp, binding, cipher, *, transport=None, clock=time.time, store=None):
        self.store = store
        self.mcp, self.binding, self.cipher = mcp, binding, cipher
        self.transport, self.clock = transport or call_tool, clock

    async def _call(self, tool, args, principal):
        require(tool in TOOLS and set(args) == TOOLS[tool], "incompatible")
        try:
            reply = await self.transport(self.mcp, tool, args, 8)
        except (OSError, asyncio.TimeoutError) as exc:
            raise FreshnessError("unavailable") from exc
        return receipt(reply, principal)

    async def _principal(self):
        try:
            response = await self.transport(self.mcp, USER_INFO_TOOL, {}, 8)
        except (OSError, asyncio.TimeoutError) as exc:
            raise FreshnessError("identity") from exc
        user = parse_splunk_username(response.get("body")) if response.get("http_status") == 200 else None
        require(user, "identity")
        return user

    async def availability(self, catalog, *, principal=None):
        require(catalog and not catalog.get("error") and catalog.get("ok"), "unavailable")
        support = evaluate_connection_support(TOOLS, catalog, check_schema)
        if support["state"] == "potential":
            return {"state": "missing", "message": "This connection does not offer all five Companion tools. "
                    "Ask the Splunk operator to check installation and enablement."}
        require(support["state"] == "available", "incompatible")
        require(str(self.mcp.url).startswith("https://") and self.mcp.verify_ssl, "tls")
        principal = principal or await self._principal()
        caps = await self._call(CAPS, {}, principal)
        limits = _record(caps.get("index_freshness"))
        mode = limits.get("mode")
        runtime, window = limits.get("max_runtime_seconds"), limits.get("max_window_seconds")
        require(isinstance(caps.get("supported_contracts"), list) and "1" in caps["supported_contracts"]
                and limits.get("template") == TEMPLATE and mode in ("off", "probe", "enabled")
                and type(runtime) is int and runtime > 0 and type(window) is int and window >= 3600, "incompatible")
        metadata = {}
        version = caps.get("app_version")
        if isinstance(version, str) and re.fullmatch(r"[0-9]{1,4}[.][0-9]{1,4}[.][0-9]{1,4}", version):
            metadata["version"] = version
        if "native_tls" in caps:
            require(caps["native_tls"] == "verified", "native_tls")
            metadata["native_tls"] = "verified"
        if mode == "off":
            return {**metadata, "state": "off", "principal": principal, "message": "The pilot is off for this Splunk user."}
        data = await self._call(INDEXES, {"schema_version": "1"}, principal)
        indexes = data.get("indexes")
        require(isinstance(indexes, list) and len(indexes) <= 50
                and all(isinstance(s, str) and INDEX.fullmatch(s) for s in indexes) and len(set(indexes)) == len(indexes))
        state = "probe" if mode == "probe" else ("ready" if indexes else "no_indexes")
        messages = {"probe": "The pilot allows access checks only.", "no_indexes": "No approved event indexes are available."}
        view = {**metadata, "state": state, "message": messages.get(state, ""), "principal": principal, "indexes": indexes,
                "hours": [h for h in MANIFEST["inputs"]["hours"]["choices"] if h * 3600 <= window],
                "runtime": min(runtime, MANIFEST["limits"]["runtime_seconds"])}
        view["revision"] = hashlib.sha256(json.dumps([self.binding, view], sort_keys=True).encode()).hexdigest()
        return view

    def prepare(self, data, view):
        require(view["state"] == "ready" and data.get("revision") == view["revision"], "changed")
        hours, threshold = data.get("hours"), data.get("threshold_minutes")
        require(set(data) <= {"revision", *MANIFEST["inputs"]} and data.get("index") in view["indexes"]
                and type(hours) is int and hours in view["hours"]
                and (threshold is None or type(threshold) is int and 1 <= threshold <= hours * 60), "invalid_inputs")
        now = int(self.clock())
        args = {"schema_version": "1", "request_id": f"{now}-{secrets.token_hex(16)}", "index": data["index"],
                "earliest_utc": _utc(now - hours * 3600), "latest_utc": _utc(now),
                "max_runtime_seconds": str(view["runtime"])}
        ticket = {"binding": self.binding, "principal": view["principal"], "args": args, "threshold": threshold}
        return {"ticket": self.cipher.encrypt(json.dumps(ticket).encode()).decode(), "request_id": args["request_id"]}

    def _ticket(self, ticket):
        require(isinstance(ticket, str) and len(ticket) < 4096, "changed")
        try:
            run = json.loads(self.cipher.decrypt(ticket.encode(), ttl=TTL_SECONDS))
        except InvalidToken:
            raise FreshnessError("changed") from None
        require(run["binding"] == self.binding, "changed")
        return run

    def _stored(self, request_id=None):
        try:
            return self.store.tickets(self.binding, request_id)
        except (OSError, sqlite3.Error) as exc:
            raise FreshnessError("storage") from exc

    def recent(self, view):
        # Never expose a ticket or index name from a different principal or an old access list.
        items = []
        for ticket in self._stored():
            try:
                run = self._ticket(ticket)
            except FreshnessError:
                continue
            args = run["args"]
            if run["principal"] == view["principal"] and args["index"] in view["indexes"]:
                duration = _timestamp(args["latest_utc"]) - _timestamp(args["earliest_utc"])
                items.append({"request_id": args["request_id"], "index": args["index"],
                              "latest_utc": args["latest_utc"], "hours": int(duration.total_seconds() // 3600),
                              "threshold_minutes": run["threshold"],
                              "expires_at": _utc(int(args["request_id"][:10]) + TTL_SECONDS)})
        return items

    async def resume(self, action, request_id):
        require(action in ("status", "cancel") and isinstance(request_id, str)
                and re.fullmatch(r"[0-9]{10}-[0-9a-f]{32}", request_id), "changed")
        tickets = self._stored(request_id)
        require(len(tickets) == 1, "expired")
        require(self._ticket(tickets[0])["args"]["request_id"] == request_id, "changed")
        result = await self.run(action, tickets[0])
        return {**result, "recovered": True}

    async def run(self, action, ticket):
        run = self._ticket(ticket)
        principal, args = run["principal"], run["args"]
        if action == "start":
            require(self.clock() - int(args["request_id"][:10]) < 60, "expired")
        require(await self._principal() == principal, "changed")
        tool = {"start": START, "status": STATUS, "cancel": CANCEL}[action]
        request_id = args["request_id"]
        key = {"schema_version": "1", "request_id": request_id}
        recovered = False
        if tool == START and self.store:
            try:
                if not self.store.remember(self.binding, request_id, ticket):
                    tool, recovered = STATUS, True
            except (OSError, sqlite3.Error) as exc:
                raise FreshnessError("storage") from exc
        try:
            row = await self._call(tool, args if tool == START else key, principal)
        except FreshnessError as exc:
            if tool != START or exc.code != "unavailable":
                raise
            # An ambiguous submit is only reconciled through Status, never by issuing another Start.
            tool, recovered = STATUS, True
            row = await self._call(STATUS, key, principal)
        require(row.get("request_id") == request_id)
        status = row.get("status")
        if status != "not_found":
            sid = hashlib.sha256(f"v1\0{principal}\0{request_id}".encode()).hexdigest()[:40]
            require(row.get("job_ref") == "discovery_freshness_" + sid)
        allowed = ("not_found", "cancel_confirmed", "cancel_unconfirmed")
        if tool == CANCEL:
            allowed += ("already_terminal",)
        else:
            allowed += ("complete", "incomplete", "running", "dispatch_unconfirmed")
            if tool == START:
                allowed += ("accepted",)
        require(status in allowed)
        response = {"status": status, "request_id": request_id, "recovered": recovered}
        if status == "complete":
            response.update(verify_complete(row, args, principal, run["threshold"]))
        elif status == "incomplete":
            code = row.get("code")
            response["message"] = ERRORS[code] if code in ("access_scope_changed", "search_failed", "search_finalized") else ERRORS["incomplete"]
        return response
