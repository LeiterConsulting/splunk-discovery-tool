"""Entry points for the standalone examples. All inputs are local and synthetic."""

import json
from pathlib import Path

from ..challenges import challenges
from ..fixture import load_example
from ..web_traffic import BUNDLE, run
from . import evidence, tools


def recipe(number):
    if number == 1:
        return tools.list_tools(tools.sample_page)
    if number == 5:
        return challenges(["missing-index"])["missing-index"]["exchanges"]
    if number == 8:
        return json.loads(Path(__file__).with_name("consumer-review.json").read_text(encoding="utf-8"))

    example = load_example(BUNDLE)
    inputs = example.inputs
    report, request = inputs["report"], inputs["request"]
    if number == 3:
        return tools.saved_searches(report)
    if number == 6:
        # Build a second saved-search inventory with one change and one unpaired row.
        after = {"generated_at": "2026-01-02T11:00:00Z", "finding_ledger": [],
                 "discovery_step_status": report["discovery_step_status"]}
        for obj in tools.saved_rows(report):
            if obj["name"] == "Request volume":
                continue
            if obj["name"] == "Error watch":
                obj = {**obj, "search": obj["search"] + " | sort - count"}
            after["finding_ledger"].append({"kind": "knowledge_object", "data": obj})
        return evidence.compare(report, after)

    verified = run(example)
    result = verified["investigate"]
    if number == 2:
        return {"request": request, "response": inputs["response"], "measurement": result}
    if number == 4:
        return verified["discover"]
    if number == 7:
        return evidence.failure_chart(result["rows"])
    if number == 9:
        query = tools.call(tools.FAILURES, {"service": "checkout"}, "checkout-1")
        return {"request": query, "response": tools.handle_failures(query, result)}
    if number == 10:
        return tools.prepare_dashboard(request["params"]["arguments"]["query"], result["rows"],
                                       verified["create"]["panels"])
    if number == 11:
        return evidence.aggregate_context(result)
    if number == 12:
        return evidence.evidence_html(result, request["id"])
    raise ValueError("Choose an example from 1 through 12")
