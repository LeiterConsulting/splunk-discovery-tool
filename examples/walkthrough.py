"""Build the portable, offline Show How It Works page from the verified example."""

import base64
import hashlib
import json
import sys
from pathlib import Path

from .challenges import challenges
from .fixture import load_example
from .investigation import investigations
from .web_traffic import BUNDLE, run

GUIDE = Path(__file__).with_name("guide")


def impact_example():
    """Verify the fixed one-app exercise, including its deliberately missing definition."""
    example = load_example(BUNDLE.parent / "potential-impact")
    report = example.inputs["report"]
    index, = report["discovered_inventory"]["indexes"]
    objects = report["object_dependencies"]["objects"]
    answers = {k: [] for k in ("direct", "macro", "other", "disabled", "unknown_owner", "uninspected")}
    answers["executions"] = {}
    for row in objects:
        if row["kind"] == "macros":
            continue
        name = row["name"]
        if not row["inspected"]:
            answers["uninspected"].append(name)
            continue
        (kind, target), = row["refs"]
        if kind == "index" and target == index:
            answers["direct"].append(name)
        else:
            parent, = [o for o in objects if (o["app"], o["kind"], o["name"]) == (row["app"], kind, target)]
            if not parent["inspected"] or parent["refs"] != [["index", index]]:
                raise ValueError("Incomplete example path")
            answers["macro" if kind == "macros" else "other"].append(name)
        if row["disabled"]:
            answers["disabled"].append(name)
        if not row.get("acl", {}).get("owner"):
            answers["unknown_owner"].append(name)
        if "last_execution_at" in row:
            answers["executions"][name] = row["last_execution_at"]
    example.verify({"discover": answers})
    return {"question": example.manifest["workflows"]["discover"], "report": report, "answers": answers}


def render() -> str:
    example = load_example(BUNDLE)
    results = run(example)
    # Copy the original files verbatim. Serializing in JS would turn 10.0 into 10,
    # which would break the example format's strict comparison of number types.
    files = {
        "manifest": "manifest.json",
        **example.manifest["inputs"],
        "results": example.manifest["expected"],
    }
    sources = {key: (BUNDLE / name).read_text(encoding="utf-8") for key, name in files.items()}
    sources["license"] = (GUIDE.parents[1] / "LICENSE").read_text(encoding="utf-8")
    data = {"sources": sources, "events": example.inputs["events"], "results": results,
            "cases": investigations(example), "challenges": challenges(), "impact": impact_example()}
    # The report includes XML. Keep all fixture text inside the inert JSON element.
    encoded = json.dumps(data, allow_nan=False, separators=(",", ":")).replace("<", r"\u003c")
    script = (GUIDE / "guide.js").read_text(encoding="utf-8")
    digest = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii")
    return (
        (GUIDE / "guide.html").read_text(encoding="utf-8")
        .replace("{{script_hash}}", digest)
        .replace("{{styles}}", (GUIDE / "guide.css").read_text(encoding="utf-8"))
        .replace("{{script}}", script)
        .replace("{{example}}", encoded)
    )


if __name__ == "__main__":
    sys.stdout.buffer.write(render().encode("utf-8"))
