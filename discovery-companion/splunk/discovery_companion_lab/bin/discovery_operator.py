"""Read-only, sanitized diagnostics for the Splunk operator view."""

import sqlite3
from configparser import ConfigParser
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from discovery_submit import transport_state
from discovery_config import APP_ID, APP_ROOT, CONTRACT_VERSION, app_info, settings
from discovery_freshness import MAX_WINDOW_SECONDS
from discovery_lab import LabError, MAX_REQUESTS, MAX_REQUESTS_PER_CALLER, RETAIN_SECONDS, SERVER_SECONDS


MCP_TOOLS = "/services/mcp_tools"


def operator_allowed(context, user):
    return (
        isinstance(user, str) and bool(user) and context.get("username") == user
        and "admin" in context.get("roles", ()) and "mcp_tool_admin" in context.get("capabilities", ())
    )


def expected_tools():
    tools = ConfigParser(interpolation=None)
    routes = ConfigParser(interpolation=None)
    tools.read(APP_ROOT / "default" / "tools.conf", encoding="utf-8")
    routes.read(APP_ROOT / "default" / "restmap.conf", encoding="utf-8")
    expected = []
    for stanza in tools.sections():
        tool = tools[stanza]
        name = stanza.removeprefix("restmap:")
        route = routes[f"script:{tool['endpoint_name']}"]
        expected.append({
            "name": name, "method": tool["method"].upper(), "endpoint": "/services" + route["match"],
            "ids": {f"{APP_ID}:{name}", f"{APP_ID}:{APP_ID}_{name}"},
        })
    return expected


def read_catalog(fetch, expected):
    def ids_at(key, **query):
        try:
            entries = fetch(MCP_TOOLS, **query).get(key)
            if isinstance(entries, list) and all(
                isinstance(item, dict) and isinstance(item.get("tool_id"), str) for item in entries
            ):
                return {item["tool_id"]: item for item in entries}
        except Exception:
            pass  # Represent an unavailable reading without exposing upstream details.
        return None

    registered = ids_at("tools")
    enabled = ids_at("enabled_tools", enabled_tools="true")

    tools = []
    for item in expected:
        if registered is not None:
            matching = item["ids"] & registered.keys()
            state = "missing" if not matching else "mismatch"
            if len(matching) == 1:
                metadata = registered[next(iter(matching))].get("_meta")
                execution = metadata.get("execution") if isinstance(metadata, dict) else None
                if (isinstance(execution, dict) and metadata.get("external_app_id") == APP_ID
                        and execution.get("type") == "api" and execution.get("method") == item["method"]
                        and execution.get("endpoint") == item["endpoint"]):
                    state = "registered"
        else:
            state = "unknown"
        tools.append({"name": item["name"], "registration": state,
                      "enabled": bool(item["ids"] & enabled.keys()) if enabled is not None else None})
    return {
        "registered": sum(tool["registration"] in {"registered", "mismatch"} for tool in tools) if registered is not None else None,
        "enabled": sum(tool["enabled"] is True for tool in tools) if enabled is not None else None,
        "tools": tools,
    }


def inspect_store(root):
    root = Path(root)
    path = root / "requests.sqlite3"
    try:
        if not path.exists():
            return {"state": "unavailable" if (root / "initialized").exists() else "not_initialized"}
        if path.stat().st_size == 0:
            return {"state": "unavailable" if (root / "initialized").exists() else "not_initialized"}
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='freshness_requests'").fetchone():
                return {"state": "not_initialized"}
            retained = db.execute("SELECT count(*) FROM freshness_requests").fetchone()[0]
            return {"state": "readable", "retained": retained}
    except (OSError, sqlite3.Error):
        return {"state": "unavailable"}


def operator_snapshot(fetch, state_root, now=None):
    try:
        mode, users, indexes = settings()
        pilot = {"mode": mode, "caller_count": len(users), "index_count": len(indexes)}
    except (LabError, OSError, ValueError, KeyError):
        pilot = {"mode": "invalid"}
    return {
        "schema_version": CONTRACT_VERSION,
        "checked_at": (now or datetime.now(timezone.utc)).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "app": app_info(),
        "native_tls": transport_state(),
        "pilot": pilot,
        "limits": {"search_seconds": SERVER_SECONDS, "window_seconds": MAX_WINDOW_SECONDS,
                   "claims_per_caller": MAX_REQUESTS_PER_CALLER, "claims_total": MAX_REQUESTS,
                   "retention_seconds": RETAIN_SECONDS},
        "catalog": read_catalog(fetch, expected_tools()),
        "store": inspect_store(state_root),
    }
