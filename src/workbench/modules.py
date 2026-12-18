"""Declarative modules, contract v1. No expression language or remote dispatch."""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, ValidationError, StrictInt

ID = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,39}$")]
LABEL = Annotated[str, Field(pattern=r"^[^<>\x00-\x1f]{1,100}$")]
VERSION = Annotated[str, Field(pattern=r"^(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})$")]
REF = Annotated[str, Field(pattern=r"^\$(inputs|steps)\.[a-z][a-z0-9_-]{0,39}$")]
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


def unresolved(view, objects):
    return [r for r in objects if r["gaps"]]


def summarize(view, objects):
    return [{"objects": len(objects), "unresolved": sum(bool(o["gaps"]) for o in objects),
             "indexes": len({i for o in objects for i in [*o["direct"], *o["via"]]})}]


BLOCKS = {
    "impact": Block({"index": "index"}, "dependencies", impact),
    "coverage": Block({"app": "app"}, "dependencies", coverage),
    "activity": Block({"index": "index"}, "activity", activity),
    "quiet_consumers": Block({"history": "activity"}, "dependencies", quiet_consumers),
    "unresolved": Block({"objects": "dependencies"}, "dependencies", unresolved),
    "summarize": Block({"objects": "dependencies"}, "summary", summarize),
}
GUIDANCE = {
    "dependency_scope": "These references are static. Verify object definitions and permissions before concluding impact.",
    "activity_limits": "Windows cover the 24 hours before each report and can overlap. Missing evidence means unknown.",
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
        invalid(".".join(map(str, issue["loc"])) + " · " + issue["msg"])
    except (ValueError, RecursionError):
        invalid("Invalid module JSON. Check the syntax and nesting.")
    order = compile_module(module)
    digest = hashlib.sha256(json.dumps(raw, sort_keys=True).encode()).hexdigest()
    return module, order, digest


def compile_module(module):
    types = {"$inputs." + key: spec.type for key, spec in module.inputs.items()}
    steps = {s.id: s for s in module.workflow}
    if len(steps) != len(module.workflow):
        invalid("Step IDs must be unique.")
    if len({i.type for i in module.inputs.values()}) != len(module.inputs):
        invalid("Each input type can be declared once.")
    for step in module.workflow:
        if step.block not in BLOCKS:
            invalid(f"{step.id} · unregistered block.")
        types["$steps." + step.id] = BLOCKS[step.block].output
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


def execute(module, order, digest, inputs, view, clock=time.monotonic):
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
        limited = len(rows) > module.policies.max_rows
        if limited:
            warnings.append(f"{step.id} reached its row limit. Later steps use only the retained rows.")
        rows = rows[:module.policies.max_rows]
        incomplete = any(row.get("state") == "unknown" or row.get("gaps") for row in rows)
        if incomplete:
            warnings.append(f"{step.id} has unresolved references or unknown activity.")
        if clock() >= deadline:
            raise HTTPException(408, f"{step.id} · module time budget exhausted.")
        values["$steps." + step.id] = rows
        receipts.append({"step": step.id, "block": step.block, "version": step.version, "rows": len(rows),
                         "status": "partial" if partial or limited or incomplete else "complete" if rows else "empty"})
    agent = module.agent
    outputs = [{"title": c.title, "component": c.component, "bind": c.bind, "rows": values[c.bind]}
               for c in module.interface]
    evidence = [rows for k, rows in values.items() if k.startswith("$steps.")]
    quiet = any(rows and rows[0].get("state") == "quiet" for rows in evidence)
    gaps = any(row.get("gaps") for rows in evidence for row in rows)
    recommendation = ""
    if agent.recommend == "quiet" and quiet:
        recommendation = "Review the latest quiet window and check whether collection is expected."
    if agent.recommend == "unresolved" and gaps:
        recommendation = "Inspect unresolved object definitions and check their application scope."
    return {"module": module.metadata.model_dump(), "digest": digest, "report": latest["report"],
            "inputs": inputs, "steps": receipts, "outputs": outputs, "warnings": warnings,
            "status": "partial" if warnings else "complete",
            "agent": {"guidance": GUIDANCE[agent.guidance], "action": agent.action, "recommendation": recommendation}}


def builtins():
    return {m.metadata.id: (m, order, digest) for m, order, digest in
            (parse((Path(__file__).with_name("modules") / filename).read_text(encoding="utf-8"))
             for filename in ("app-coverage.json", "index-impact.json"))}
