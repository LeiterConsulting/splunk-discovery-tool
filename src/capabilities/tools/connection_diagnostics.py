"""Read-only MCP checks. Never submit a search, create a dashboard or return raw tool payloads."""

from datetime import datetime, timezone

from capabilities.tools import dashboards, index_freshness as freshness
from discovery_dependencies import TOOL as DEPENDENCIES

CORE = {
    "splunk_get_info": "get_splunk_info",
    "splunk_get_indexes": "get_indexes",
    "splunk_get_index_info": "get_index_info",
    "splunk_get_metadata": "get_metadata",
    "splunk_get_kv_store_collections": "get_kv_store_collections",
    "splunk_get_knowledge_objects": "get_knowledge_objects",
    "splunk_run_query": "run_splunk_query",
}


def _check(names, catalog, checker=None, aliases=None):
    listed = set(catalog["tools"])
    schemas = catalog.get("schemas") or {}
    missing, incompatible = [], []
    for name in names:
        if name not in listed:
            if (aliases or {}).get(name) not in listed:
                missing.append(name)
        elif checker and checker(name, schemas.get(name)):
            incompatible.append(name)
    return {"state": "incompatible" if incompatible else "missing" if missing else "listed",
            "missing": missing, "incompatible": incompatible, "total": len(names)}


async def diagnose(mcp, load_catalog, local):
    report = {"checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "state": "unchecked"}
    if not str(mcp.url).startswith("https://") or not mcp.verify_ssl:
        return {**report, "state": "tls", "message": "Use HTTPS with certificate verification. No credentials were sent."}
    if not mcp.token:
        return {**report, "state": "token", "message": "Save a token for this connection first."}
    catalog = await load_catalog()
    if not catalog or catalog.get("error") or not catalog.get("ok") or catalog.get("checking"):
        reason = (catalog or {}).get("error")
        message = "Could not refresh the MCP catalog. Check TLS and the endpoint in Troubleshoot."
        if reason in ("HTTP 401", "HTTP 403"):
            message = "Splunk refused the catalog request. Check the token and MCP access."
        return {**report, "state": "unavailable", "message": message}
    service = freshness.Freshness(mcp, None, None)
    principal = None
    if dashboards.USER_INFO_TOOL in catalog["tools"]:
        try:
            principal = await service._principal()
        except freshness.FreshnessError:
            pass
    core = _check(CORE, catalog, aliases=CORE)
    constellation = _check([dashboards.CREATE_TOOL, dashboards.STATUS_TOOL], catalog, dashboards.check_tool_schema)
    constellation.update(enabled=local["splunk_dashboards"], inspect=dashboards.supports_source_inspection(catalog))
    companion = _check(freshness.TOOLS, catalog, freshness.check_schema)
    companion["enabled"] = local[freshness.NAME]
    companion["installed"] = local.get("freshness_installed")
    companion["dependencies_listed"] = DEPENDENCIES in catalog["tools"]
    if companion["state"] == "listed":
        if not principal:
            companion.update(state="identity", message=freshness.ERRORS["identity"])
        else:
            try:
                view = await service.availability(catalog, principal=principal)
                companion.update({key: view[key] for key in ("state", "message", "version", "runtime", "native_tls") if key in view})
                if "indexes" in view:
                    companion["index_count"] = len(view["indexes"])
            except freshness.FreshnessError as exc:
                companion.update(state=exc.code, message=str(exc))
    elif companion["state"] == "missing":
        companion["message"] = "Check Companion installation, tool registration and enablement for this user."
    elif companion["state"] == "incompatible":
        companion["message"] = "Check the Companion version and MCP registration schema."
    return {**report, "state": "checked", "principal": principal, "tool_count": len(catalog["tools"]),
            "core": core, "constellation": constellation, "companion": companion}
