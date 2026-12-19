"""Declarative modules, contract v1. No expression language or remote dispatch."""
from __future__ import annotations

import hashlib
import json
import time
from collections import Counter
from dataclasses import dataclass
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, ValidationError, StrictInt

from .environment import MAX_OBJECTS

ID = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,39}$")]
LABEL_PATTERN = r"^[^<>\x00-\x1f]{1,100}$"
LABEL = Annotated[str, Field(pattern=LABEL_PATTERN)]
VERSION_PATTERN = r"^(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})$"
VERSION = Annotated[str, Field(pattern=VERSION_PATTERN)]
REF_PATTERN = r"^\$(inputs|steps)\.[a-z][a-z0-9_-]{0,39}$"
REF = Annotated[str, Field(pattern=REF_PATTERN)]
MAX_DEFINITION = 16384


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Metadata(Strict):
    id: ID
    version: VERSION
    name: LABEL
    description: LABEL


class Input(Strict):
    type: Literal["app", "index"]
    label: LABEL


class Step(Strict):
    id: ID
    block: ID
    version: StrictInt = Field(ge=1, le=1)
    inputs: dict[ID, REF] = Field(max_length=3)


class Component(Strict):
    component: Literal["dependencies", "activity", "summary"]
    version: StrictInt = Field(ge=1, le=1)
    title: LABEL
    bind: REF


class Policy(Strict):
    mode: Literal["read_only"]
    max_rows: int = Field(ge=1, le=100)
    timeout_ms: int = Field(ge=10, le=2000)


class Agent(Strict):
    guidance: Literal["dependency_scope", "activity_limits"]
    action: Literal["draft_question", "none"]
    recommend: Literal["quiet", "unresolved", "never"]


class Manifest(Strict):
    apiVersion: Literal["discovery.tool/v1"]
    kind: Literal["Module"]
    metadata: Metadata
    inputs: dict[ID, Input] = Field(min_length=1, max_length=2)
    workflow: list[Step] = Field(min_length=1, max_length=8)
    interface: list[Component] = Field(min_length=1, max_length=5)
    policies: Policy
    agent: Agent


@dataclass(frozen=True)
class Block:
    inputs: dict
    output: str
    method: object
    title: str
    help: str


@dataclass(frozen=True)
class PartialRows:
    rows: list
    warning: str


def impact(view, index):
    return [r for r in view["objects"] if index in r["direct"] or index in r["via"]]


def coverage(view, app):
    return [r for r in view["objects"] if r["app"] == app]


def activity(view, index):
    return [{"report": h["report"], "at": h["at"], "index": index,
             **({"latest_time": h["latest_time"]} if "latest_time" in h else {}),
             **h["indexes"].get(index, {"state": "unknown", "events": None})} for h in view["history"]]


def quiet_consumers(view, history):
    """Join the latest measured quiet window to potentially affected saved searches."""
    if not history or history[0]["state"] != "quiet":
        return []
    searches = [r for r in impact(view, history[0]["index"]) if r["kind"] == "saved_searches"]
    enabled = [r for r in searches if r["disabled"] is False]
    if any(r["disabled"] is None for r in searches):
        return PartialRows(enabled, "Excluded searches with unknown enablement.")
    return enabled


def quiet_assessment(latest, rows):
    """Keep eligibility separate from match counts, even for a summary-only interface."""
    state = latest["state"]
    reason = {
        "metric_active": "This metric index received points. Quiet checks apply only to event indexes.",
        "metric_no_points": "No metric points were observed. Quiet checks apply only to event indexes.",
        "metric_unknown": "Metric activity could not be verified. Quiet checks apply only to event indexes.",
        "active": "The latest window has events. This check only lists consumers of a quiet index.",
        "empty": "This index has no recorded history of events, so it does not qualify as quiet.",
        "quiet": ("Review the matching definitions. A reference alone cannot establish execution or impact."
                  if rows else "No enabled saved search matched in the available evidence. Other consumers may exist."),
        "unknown": "The latest activity is unknown. Check the report coverage before assessing consumers.",
    }[state]
    return {**latest, "matches": len(rows) if state == "quiet" else None, "limited": False, "reason": reason}


def unresolved(view, objects):
    return [r for r in objects if r["gaps"]]


def summarize(view, objects):
    return [{"objects": len(objects), "unresolved": sum(bool(o["gaps"]) for o in objects),
             "indexes": len({i for o in objects for i in [*o["direct"], *o["via"]]})}]


BLOCKS = {
    "impact": Block({"index": "index"}, "dependencies", impact, "Potential index consumers",
                    "Find direct and inferred references to an index, including disabled objects."),
    "coverage": Block({"app": "app"}, "dependencies", coverage, "Application objects",
                      "List objects attributed to the selected app."),
    "activity": Block({"index": "index"}, "activity", activity, "Recent index activity",
                      "Read up to 12 saved 24-hour windows, newest first. Windows can overlap."),
    "quiet_consumers": Block({"history": "activity"}, "dependencies", quiet_consumers,
                             "Enabled saved searches for a quiet index",
                             "Keep enabled saved searches only when the latest measured window is quiet."),
    "unresolved": Block({"objects": "dependencies"}, "dependencies", unresolved, "Evidence gaps for manual review",
                        "Keep matches with missing definitions or unresolved references across the full input."),
    "summarize": Block({"objects": "dependencies"}, "summary", summarize, "Dependency summary",
                       "Count all input objects, objects with gaps and distinct referenced indexes before paging."),
}
GUIDANCE = {
    "dependency_scope": "These references are static. Verify object definitions and permissions before concluding impact.",
    "activity_limits": "Windows cover the 24 hours before each report and can overlap. Missing evidence means unknown.",
}
RECOMMENDATIONS = {
    "quiet": "Review the latest quiet window and check whether collection is expected.",
    "unresolved": "Inspect unresolved object definitions and check their application scope.",
}


def invalid(message):
    raise HTTPException(400, message)


def unique_keys(pairs):
    if any(key in ("constructor", "prototype", "__proto__") for key, value in pairs):
        invalid("Reserved key in module definition.")
    if len(dict(pairs)) != len(pairs):
        invalid("Duplicate JSON key. Give each property a unique name.")
    return dict(pairs)


def parse(source):
    if len(source.encode()) > MAX_DEFINITION:
        invalid("Keep the JSON module under 16 KiB.")
    try:
        raw = json.loads(source, object_pairs_hook=unique_keys)
        module = Manifest.model_validate(raw)
    except ValidationError as exc:
        issue = exc.errors()[0]
        message = issue["msg"]
        if issue["type"] == "string_pattern_mismatch":
            pattern = issue["ctx"]["pattern"]
            message = {
                LABEL_PATTERN: "Use 1–100 characters without angle brackets or control characters.",
                VERSION_PATTERN: "Use a version such as 1.0.0 with three numeric parts.",
                REF_PATTERN: "Use $inputs.name or $steps.name.",
            }.get(pattern, "Start with a lowercase letter. Use up to 40 lowercase letters, digits, hyphens or underscores.")
        invalid(".".join(map(str, issue["loc"])) + " · " + message)
    except json.JSONDecodeError as exc:
        invalid(f"Line {exc.lineno}, column {exc.colno} · {exc.msg}")
    except (ValueError, RecursionError):
        invalid("Invalid module JSON. Check the syntax and nesting.")
    order = compile_module(module)
    digest = hashlib.sha256(json.dumps(raw, sort_keys=True).encode()).hexdigest()
    return module, order, digest


def binding_types(module):
    types = {"$inputs." + key: spec.type for key, spec in module.inputs.items()}
    for step in module.workflow:
        if step.block not in BLOCKS:
            invalid(f"{step.id} · unregistered block.")
        types["$steps." + step.id] = BLOCKS[step.block].output
    return types


def binding_choices(module):
    """Suggest sources for new steps and legal single edits of a validated draft."""
    sources = {}
    for ref, kind in binding_types(module).items():
        sources.setdefault(kind, []).append(ref)

    def choices(position, name, kind, current):
        options = [current]
        for ref in sources[kind]:
            if ref == current:
                continue
            # Type alone cannot rule out cycles or disconnecting the only consumer.
            candidate = module.model_copy(deep=True)
            if name is None:
                candidate.interface[position].bind = ref
            else:
                candidate.workflow[position].inputs[name] = ref
            try:
                compile_module(candidate)
            except HTTPException as exc:
                if exc.status_code != 400:
                    raise
                continue
            options.append(ref)
        return options

    steps = {s.id: {name: choices(i, name, kind, s.inputs[name])
                    for name, kind in BLOCKS[s.block].inputs.items()}
             for i, s in enumerate(module.workflow)}
    outputs = [choices(i, None, c.component, c.bind) for i, c in enumerate(module.interface)]
    return {"sources": sources, "steps": steps, "outputs": outputs}


def compile_module(module):
    types = binding_types(module)
    steps = {s.id: s for s in module.workflow}
    if len(steps) != len(module.workflow):
        invalid("Step IDs must be unique.")
    if len({i.type for i in module.inputs.values()}) != len(module.inputs):
        invalid("Each input type can be declared once.")
    graph = {}
    used = set()
    for step in module.workflow:
        contract = BLOCKS[step.block]
        if contract.inputs.keys() != step.inputs.keys():
            invalid(f"{step.id} · expected inputs {', '.join(contract.inputs)}.")
        for name, ref in step.inputs.items():
            if types.get(ref) != contract.inputs[name]:
                invalid(f"{step.id}.{name} · expected {contract.inputs[name]} from a declared binding.")
            used.add(ref)
        graph[step.id] = [ref.split(".")[1] for ref in step.inputs.values() if ref.startswith("$steps.")]
    for component in module.interface:
        if types.get(component.bind) != component.component:
            invalid(f"{component.title} · incompatible or missing {component.component} output.")
        used.add(component.bind)
    try:
        order = list(TopologicalSorter(graph).static_order())
    except CycleError:
        invalid("Workflow contains a cycle. Bind to an independent step.")
    if set(types) - used:
        invalid("Unused input or result " + sorted(set(types) - used)[0])
    if module.agent.recommend == "quiet" and "activity" not in types.values():
        invalid("Quiet recommendations require activity evidence.")
    if module.agent.recommend == "unresolved" and "dependencies" not in types.values():
        invalid("Unresolved recommendations require dependency evidence.")
    return [steps[k] for k in order]


def priority(row):
    # Preserve the stable report order for otherwise identical objects.
    enabled_search = row["kind"] == "saved_searches" and row["disabled"] is False
    return (not enabled_search, row["disabled"] is True, not row["gaps"],
            row["app"].casefold(), row["name"].casefold(), row["kind"])


def output_page(component, rows, limit, request=None):
    """Slice a single result only after the entire workflow has been evaluated."""
    size = request.size if request else min(25, limit)
    number = request.page if request else 1
    selected = request.filter if request else "all"
    if size > limit:
        invalid(f"Choose at most {limit} rows per page for this module.")
    predicates = {}
    counts = {"all": len(rows)}
    if component == "dependencies":
        counts.update(Counter("kind:" + row["kind"] for row in rows))
        predicates = {
            "enabled": lambda row: row["kind"] == "saved_searches" and row["disabled"] is False,
            "gaps": lambda row: bool(row["gaps"]),
            "disabled": lambda row: row["disabled"] is True,
        }
        counts.update({key: sum(test(row) for row in rows) for key, test in predicates.items()})
    if selected not in counts:
        invalid("Choose a filter available for this output.")
    if selected != "all":
        test = predicates.get(selected, lambda row: selected == "kind:" + row["kind"])
        rows = [row for row in rows if test(row)]
    if component == "dependencies":
        rows = sorted(rows, key=priority)
    pages = max(1, (len(rows) + size - 1) // size)
    if number > pages:
        invalid("Page is outside this result.")
    start = (number - 1) * size
    return {"rows": rows[start:start + size], "total": counts["all"], "matched": len(rows),
            "page": number, "pages": pages, "size": size, "filter": selected, "counts": counts}


def execute(module, order, digest, inputs, view, clock=time.monotonic, *, page=None):
    if not view["history"]:
        raise HTTPException(409, "A saved discovery report is required to run this module.")
    if inputs.keys() != module.inputs.keys():
        invalid("Provide exactly the declared inputs.")
    values = {}
    for key, field in module.inputs.items():
        choices = view["apps" if field.type == "app" else "indexes"]
        if inputs[key] not in choices:
            invalid(f"{key} · choose a value in the current report.")
        values["$inputs." + key] = inputs[key]
    deadline = clock() + module.policies.timeout_ms / 1000
    receipts = []
    assessments = {}
    warnings = list(view["warnings"])
    latest = view["history"][0]
    for step in order:
        if clock() >= deadline:
            raise HTTPException(408, f"{step.id} · module time budget exhausted.")
        args = {k: values[ref] for k, ref in step.inputs.items()}
        rows = BLOCKS[step.block].method(view, **args)
        partial = isinstance(rows, PartialRows)
        if partial:
            warnings.append(f"{step.id} · {rows.warning}")
            rows = rows.rows
        if len(rows) > MAX_OBJECTS:
            invalid(f"{step.id} exceeds the saved inventory limit.")
        ref = "$steps." + step.id
        incomplete = any(row.get("state") in ("unknown", "metric_unknown") or row.get("gaps") for row in rows)
        if incomplete:
            title = next((c.title for c in module.interface if c.bind == ref), f"Step {step.id}")
            reason = "Unknown activity in one or more windows." if step.block == "activity" else "Unresolved references."
            warnings.append(f"{title} · {reason}")
        if clock() >= deadline:
            raise HTTPException(408, f"{step.id} · module time budget exhausted.")
        values[ref] = rows
        if step.block == "quiet_consumers":
            assessments[ref] = quiet_assessment(args["history"][0], rows)
        elif step.block == "summarize" and step.inputs["objects"] in assessments:
            assessments[ref] = assessments[step.inputs["objects"]]
        receipts.append({"step": step.id, "block": step.block, "version": step.version, "rows": len(rows),
                         "status": "partial" if partial or incomplete else "complete" if rows else "empty"})
    agent = module.agent
    outputs = []
    for position, c in enumerate(module.interface):
        if page and page.output != position:
            continue
        output = {"title": c.title, "component": c.component, "bind": c.bind,
                  **output_page(c.component, values[c.bind], module.policies.max_rows, page)}
        if c.bind in assessments:
            output["quiet_check"] = assessments[c.bind]
            if not output["rows"]:
                output["empty_reason"] = assessments[c.bind]["reason"]
        outputs.append(output)
    if not outputs:
        invalid("Choose an output from this definition.")
    if clock() >= deadline:
        raise HTTPException(408, "Module time budget exhausted while preparing results.")
    evidence = [rows for k, rows in values.items() if k.startswith("$steps.")]
    quiet = any(rows and rows[0].get("state") == "quiet" for rows in evidence)
    gaps = any(row.get("gaps") for rows in evidence for row in rows)
    recommend = (agent.recommend == "quiet" and quiet) or (agent.recommend == "unresolved" and gaps)
    return {"module": module.metadata.model_dump(), "digest": digest, "report": latest["report"],
            "max_page_size": module.policies.max_rows,
            "inputs": inputs, "steps": receipts, "outputs": outputs, "warnings": warnings,
            "status": "partial" if warnings else "complete",
            "agent": {"guidance": GUIDANCE[agent.guidance], "action": agent.action,
                      "recommendation": RECOMMENDATIONS[agent.recommend] if recommend else ""}}


def builtins():
    return {m.metadata.id: (m, order, digest) for m, order, digest in
            (parse((Path(__file__).with_name("modules") / filename).read_text(encoding="utf-8"))
             for filename in ("app-coverage.json", "index-impact.json"))}
