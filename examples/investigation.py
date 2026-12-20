"""Derive offline search variations from the verified web traffic example."""

from copy import deepcopy

from .fixture import Example, same_json


def investigations(example: Example) -> dict:
    """Build a fixed set of teaching examples. Nothing here parses or executes SPL."""
    base = example.inputs["request"]
    args = base["params"]["arguments"]
    start, end = int(args["earliest_time"]), int(args["latest_time"])
    if end - start != 3600 or start % 900:
        raise ValueError("The lesson needs one hour aligned to a 15-minute boundary")
    queries = {
        "service": args["query"],
        "rate": args["query"] + " | eval failure_pct=round(100 * failures / requests, 2)",
        "time": "index=web_demo | bin _time span=15m | stats count AS requests sum(is_error) AS failures BY _time",
        "limited": args["query"] + " | sort 0 service",
    }
    cases = {}
    windows = {"hour": (start, end), "first": (start, start + 1800), "last": (start + 1800, end)}
    for window, (lower, upper) in windows.items():
        events = [e for e in example.inputs["events"] if lower <= int(e["_time"]) < upper]
        for mode, query in queries.items():
            request = deepcopy(base)
            limit = 2 if mode == "limited" else args["row_limit"]
            if (mode, window) != ("service", "hour"):
                request["id"] = f"web-traffic-{mode}-{window}"
            request["params"]["arguments"].update(
                query=query, earliest_time=str(lower), latest_time=str(upper), row_limit=limit
            )
            groups = {}
            for event in events:
                if mode == "time":
                    field, key = "_time", int(event["_time"]) // 900 * 900
                else:
                    field, key = "service", event["service"]
                row = groups.setdefault(key, {field: key, "requests": 0, "failures": 0})
                row["requests"] += 1
                row["failures"] += int(event["is_error"])
            rows = [groups[key] for key in sorted(groups)]
            if mode == "rate":
                for row in rows:
                    row["failure_pct"] = round(100 * row["failures"] / row["requests"], 2)
            if not rows or (len(rows) > limit) != (mode == "limited"):
                raise ValueError("Unexpected group coverage in the investigation example")
            response = {
                "jsonrpc": "2.0",
                "id": request["id"],
                "result": {"isError": False, "structuredContent": {"status_code": 200, "results": rows[:limit]}},
            }
            if len(rows) > limit:
                response["result"]["structuredContent"].update(truncated=True, total_rows=len(rows))
            cases[f"{mode}-{window}"] = {"request": request, "response": response, "groups": len(rows)}
    if not same_json(cases["service-hour"]["response"], example.inputs["response"]):
        raise ValueError("The default investigation must match the original sample")
    return cases
