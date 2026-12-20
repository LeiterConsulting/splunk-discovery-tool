"""Small synthetic MCP exchanges. No network transport, credentials or server."""

import json


FAILURES = "demo_count_failures"
SERVICES = ("cart", "catalog", "checkout")


def sample_page(request):
    """Synthetic two-page catalog. The custom tool is only on the second page."""
    tools = []
    for name, description, properties in [
        ("splunk_run_query", "Run the sample query", {
            "query": {"type": "string"}, "earliest_time": {"type": "string"},
            "latest_time": {"type": "string"}, "row_limit": {"type": "integer", "minimum": 1, "maximum": 100},
        }),
        ("splunk_get_knowledge_objects", "List sample saved searches", {
            "type": {"type": "string", "enum": ["saved_searches"]},
            "row_limit": {"type": "integer", "minimum": 1, "maximum": 100},
        }),
        (FAILURES, "Count failed requests in the sample hour for one service", {
            "service": {"type": "string", "enum": list(SERVICES)},
        }),
    ]:
        tools.append({"name": name, "description": description, "inputSchema": {
            "type": "object", "properties": properties, "required": list(properties), "additionalProperties": False,
        }})
    cursor = request["params"].get("cursor")
    if cursor is None:
        result = {"tools": tools[:2], "nextCursor": "next"}
    elif cursor == "next":
        result = {"tools": tools[2:]}
    else:
        raise ValueError("Unknown sample cursor")
    return {"jsonrpc": "2.0", "id": request["id"], "result": result}


def list_tools(exchange):
    """EX-01. Supply a request/reply function for an already initialized session."""
    pages, schemas, seen = [], {}, set()
    params = {}
    for number in range(1, 11):
        request = {"jsonrpc": "2.0", "id": f"catalog-{number}", "method": "tools/list", "params": params}
        response = exchange(request)
        if (not isinstance(response, dict) or response.get("jsonrpc") != "2.0"
                or response.get("id") != request["id"] or "error" in response):
            raise ValueError("Catalog reply failed or mismatched")
        result = response.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            raise ValueError("Missing tools page")
        for tool in result["tools"]:
            if not isinstance(tool, dict) or not isinstance(tool.get("inputSchema"), dict):
                raise ValueError("Expected an input schema")
            name = tool.get("name")
            if not isinstance(name, str) or not name or name in schemas:
                raise ValueError("Missing or duplicate tool name")
            schemas[name] = tool["inputSchema"]
        pages.append({"request": request, "response": response})
        if "nextCursor" not in result:
            return {"pages": pages, "names": list(schemas)}
        cursor = result["nextCursor"]
        if not isinstance(cursor, str) or not cursor or cursor in seen:
            raise ValueError("Invalid or repeated cursor")
        seen.add(cursor)
        params = {"cursor": cursor}
    raise ValueError("Incomplete catalog after ten pages")


def call(name, arguments, request_id):
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}}


def reply(request, rows):
    content = {"status_code": 200, "results": rows}
    return {"jsonrpc": "2.0", "id": request["id"], "result": {
        "isError": False, "structuredContent": content,
        "content": [{"type": "text", "text": json.dumps(content)}],
    }}


def saved_rows(report):
    """Read only the fields used in the two single-page teaching examples."""
    status = report["discovery_step_status"]["knowledge_objects:saved_searches"]
    if status["status"] != "ok" or status.get("truncated"):
        raise ValueError("Saved search coverage is incomplete")
    rows = []
    seen = set()
    for entry in report["finding_ledger"]:
        if entry["kind"] != "knowledge_object" or entry["data"]["ko_type"] != "saved_searches":
            continue
        row = entry["data"]
        identity = (row["app"], row["name"])
        if not all(identity) or identity in seen or row["disabled"] not in ("0", "1"):
            raise ValueError("Ambiguous saved search identity or state")
        seen.add(identity)
        rows.append({key: row[key] for key in ("app", "name", "ko_type", "disabled", "search")})
    if len(rows) >= 100:
        raise ValueError("Check for another page")
    return rows


def saved_searches(report):
    """EX-03. Reconstruct a single complete page from the synthetic finding ledger."""
    request = call("splunk_get_knowledge_objects", {"type": "saved_searches", "row_limit": 100}, "objects")
    response = reply(request, saved_rows(report))
    normalized = []
    for row in response["result"]["structuredContent"]["results"]:
        normalized.append({"app": row["app"], "name": row["name"], "enabled": row["disabled"] == "0"})
    return {"request": request, "response": response, "objects": normalized}


def handle_failures(request, measurement):
    """EX-09. Pure handler for a single tool over a verified hour. No user-supplied SPL."""
    if not isinstance(request, dict):
        raise ValueError("Expected an MCP request")
    params = request.get("params")
    if (request.get("jsonrpc") != "2.0" or request.get("method") != "tools/call"
            or not isinstance(request.get("id"), str) or not request["id"]
            or not isinstance(params, dict) or params.get("name") != FAILURES):
        raise ValueError("Expected a demo_count_failures request with a string ID")
    args = params.get("arguments")
    if not isinstance(args, dict) or set(args) != {"service"} or args["service"] not in SERVICES:
        raise ValueError("Choose one listed service")
    matches = [row for row in measurement["rows"] if row["service"] == args["service"]]
    if len(matches) != 1:
        raise ValueError("A missing or ambiguous result is not a zero")
    return reply(request, [{"service": args["service"], "failures": matches[0]["failures"],
                            "earliest": measurement["earliest"], "latest": measurement["latest"]}])


def prepare_dashboard(query, rows, panels):
    """EX-10. Simulate a new rolling hour with the same service totals as EX-02."""
    scope = {"source": {"kind": "spl", "query": query}, "time_range": {"earliest": "-1h", "latest": "now"}}
    inspection = call("constellation_inspect_dashboard_source", {
        "schema_version": "1", "expected_user": "demo_analyst", "scope_json": json.dumps(scope),
    }, "inspect")
    if not 1 <= len(rows) < 100:
        raise ValueError("Inspect a nonempty sample below the cap before proposing panels")
    profile = {
        "schema_version": "1", "status": "observed", "source": {"kind": "spl", "language": "spl"},
        "time_range": scope["time_range"],
        "sample": {"rows": len(rows), "row_limit": 100, "completion": "complete",
                   "grain": "existing_search_output", "reasons": []},
        "fields": [
            {"name": key, "present": len(rows), "missing": 0, "multivalue": 0,
             "numeric": sum(type(row[key]) is int for row in rows)}
            for key in ("service", "requests", "failures")
        ],
    }
    brief = {
        "title": "Web service health",
        "purpose": "Help the shift lead locate services with a high failure rate.",
        "requirements": "Sum requests and failures across services. Compute each rate from its own counts.",
        **scope, "pages": [{"name": "Overview", "panels": [p["title"] for p in panels]}],
        "provenance": {"kind": "conversation", "label": "Synthetic exercise"},
    }
    return {"preview_only": True, "inspection_request": inspection, "simulated_profile": profile,
            "proposed_brief": brief, "fallback_spl": query}
