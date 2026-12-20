"""Reproduce the web traffic example locally. No SPL interpreter or MCP client."""

import argparse
import csv
import json
from datetime import datetime, timezone
from pathlib import Path

from .fixture import Example, load_example, same_json

BUNDLE = Path(__file__).parent / "fixtures" / "web-traffic"


def discover(report: dict) -> dict:
    """Follow the two kinds of edges in this one-index teaching example."""
    inventory = report["discovered_inventory"]
    (index,) = inventory["indexes"]
    graph = report["object_dependencies"]
    if inventory["index_types"][index] != "event" or graph["limited"] is not False:
        raise ValueError("Discover requires a complete event-index snapshot")
    for kind in ("saved_searches", "views"):
        step = report["discovery_step_status"][f"knowledge_objects:{kind}"]
        if step["status"] != "ok" or step.get("truncated"):
            raise ValueError(f"Incomplete discovery of {kind}")

    objects = {}
    for obj in graph["objects"]:
        key = obj["app"], obj["kind"], obj["name"]
        if key in objects:
            raise ValueError("Ambiguous object in the same app")
        if obj["inspected"] is not True or obj["disabled"] is not False:
            raise ValueError("This example requires inspected, enabled objects")
        objects[key] = obj["refs"]

    direct, inferred = [], []
    for (app, kind, name), refs in objects.items():
        if kind == "saved_searches" and ["index", index] in refs:
            direct.append(name)
        elif kind == "views":
            for target, search in refs:
                if target != "saved_searches" or (app, target, search) not in objects:
                    raise ValueError("Unresolved dashboard reference in this app")
                if ["index", index] in objects[app, target, search]:
                    inferred.append({"name": name, "via": search})
    inferred.sort(key=lambda row: (row["name"], row["via"]))
    return {"index": index, "direct": sorted(direct), "inferred": inferred}


def _utc(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def investigate(index: str, events: list, request: dict, response: dict) -> dict:
    """Calculate the fixed example query from CSV, then check the sample MCP exchange."""
    params = request["params"]
    args = params["arguments"]
    query = f"index={index} | stats count AS requests sum(is_error) AS failures BY service"
    if (
        request.keys() != {"jsonrpc", "id", "method", "params"}
        or request["jsonrpc"] != "2.0"
        or request["method"] != "tools/call"
        or not isinstance(request["id"], str)
        or not request["id"]
        or params.keys() != {"name", "arguments"}
        or params["name"] != "splunk_run_query"
        or args.keys() != {"query", "earliest_time", "latest_time", "row_limit"}
        or args["query"] != query
    ):
        raise ValueError("Unexpected sample query or tool")
    if not all(isinstance(args[t], str) and args[t].isdecimal() for t in ("earliest_time", "latest_time")):
        raise ValueError("Expected absolute epoch seconds for the search window")
    start, end = int(args["earliest_time"]), int(args["latest_time"])
    limit = args["row_limit"]
    if not 0 < end - start <= 3600 or type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("Expected a bounded hour and at most 100 result rows")

    groups = {}
    for event in events:
        if event.keys() != {"_time", "index", "service", "is_error"}:
            raise ValueError("Unexpected event fields")
        if event["index"] != index or not start <= int(event["_time"]) < end:
            raise ValueError("Event outside the example index or time window")
        service = event["service"]
        if not service.strip() or event["is_error"] not in ("0", "1"):
            raise ValueError("Each event needs a service and a binary error flag")
        row = groups.setdefault(service, {"service": service, "requests": 0, "failures": 0})
        row["requests"] += 1
        row["failures"] += int(event["is_error"])

    rows = [groups[name] for name in sorted(groups)]
    if not rows or len(rows) >= limit:
        raise ValueError("Empty or potentially capped result set")
    calculated = {
        "jsonrpc": "2.0",
        "id": request["id"],
        "result": {"isError": False, "structuredContent": {"status_code": 200, "results": rows}},
    }
    if not same_json(response, calculated):
        raise ValueError("Sample MCP response disagrees with the request or the event counts")

    requests = sum(row["requests"] for row in rows)
    failures = sum(row["failures"] for row in rows)
    return {
        "earliest": _utc(start),
        "latest": _utc(end),
        "rows": rows,
        "requests": requests,
        "failures": failures,
        "failure_rate_pct": 100 * failures / requests,
    }


def create(measurement: dict) -> dict:
    """Preview four panels over the same three grouped rows."""
    rows = measurement["rows"]
    counts = {r["service"]: r["failures"] for r in rows}
    rates = {r["service"]: 100 * r["failures"] / r["requests"] for r in rows}
    return {
        "preview_only": True,
        "panels": [
            {"title": "Requests", "type": "single", "value": measurement["requests"]},
            {"title": "Failures", "type": "single", "value": measurement["failures"]},
            {"title": "Failures by service", "type": "bar", "values": counts},
            {"title": "Failure rate (%)", "type": "bar", "values": rates},
        ],
    }


def run(example: Example) -> dict:
    inputs = example.inputs
    if example.manifest["id"] != "web-traffic" or inputs.keys() != {
        "report",
        "events",
        "request",
        "response",
    }:
        raise ValueError("Expected the web-traffic bundle with four inputs")
    references = discover(inputs["report"])
    measurement = investigate(references["index"], inputs["events"], inputs["request"], inputs["response"])
    actual = {"discover": references, "investigate": measurement, "create": create(measurement)}
    example.verify(actual)
    return actual


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Print verified results as JSON")
    options = parser.parse_args()
    try:
        example = load_example(BUNDLE)
        result = run(example)
    except (OSError, csv.Error, ValueError, TypeError, KeyError, AttributeError, OverflowError) as exc:
        parser.exit(1, f"Web traffic verification failed: {exc}\n")
    if options.json:
        print(json.dumps(result, indent=2))
        return

    refs, stats = result["discover"], result["investigate"]
    questions = example.manifest["workflows"]
    print(f"{example.manifest['title']} (synthetic, offline)")
    print(f"\nDiscover   {questions['discover']}")
    print("  Direct references  " + ", ".join(refs["direct"]))
    for ref in refs["inferred"]:
        print(f"  Inferred reference {ref['name']} via {ref['via']}")
    print("  References alone cannot establish whether a search ran.")
    print(f"\nInvestigate   {questions['investigate']}")
    print(f"  {stats['earliest']} to {stats['latest']} (exclusive)")
    for row in stats["rows"]:
        print(f"  {row['service']:<12} {row['requests']:>3} requests   {row['failures']} failures")
    print(
        f"  Total        {stats['requests']:>3} requests   {stats['failures']} failures ({stats['failure_rate_pct']}%)"
    )
    print(f"  {len(stats['rows'])} grouped rows match the sample MCP reply.")
    print(f"\nCreate   {questions['create']}")
    for panel in result["create"]["panels"]:
        value = (
            panel["value"] if "value" in panel else ", ".join(f"{k} {v}" for k, v in panel["values"].items())
        )
        print(f"  {panel['title']:<22} {value}")
    print("  Preview only. No dashboard saved.")
    print("\nAll three workflows match the expected results.")


if __name__ == "__main__":
    main()
