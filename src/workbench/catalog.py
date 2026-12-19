"""Workspace publication, with immutable local versions and explicit promotion."""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from uuid import uuid4

from cryptography.fernet import InvalidToken
from fastapi import HTTPException, Request
from pydantic import Field

from .environment import environment
from .investigations import edit
from .modules import (BLOCKS, GUIDANCE, ID, MAX_DEFINITION, RECOMMENDATIONS, VERSION, Strict,
                      binding_choices, builtins, execute, invalid, parse)


class Run(Strict):
    id: ID
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    report: str = Field(max_length=100)
    inputs: dict[ID, str] = Field(max_length=2)


class Page(Run):
    snapshot: str = Field(pattern=r"^[0-9a-f]{64}$")
    output: int = Field(ge=0, lt=5)
    page: int = Field(ge=1)
    size: int = Field(ge=1, le=100)
    filter: str = Field(default="all", max_length=80)
    source: str | None = Field(default=None, max_length=MAX_DEFINITION)


class Draft(Strict):
    source: str = Field(max_length=MAX_DEFINITION)
    inputs: dict[ID, str] = Field(default_factory=dict, max_length=2)
    review: str = Field(default="", max_length=256)


class Activate(Strict):
    id: ID
    version: VERSION | None
    revision: int = Field(ge=1)


def admin(ctx):
    if not ctx.admin:
        raise HTTPException(403, "Only administrators can manage local modules.")


def active(records):
    catalog = builtins()
    for key, entry in records.items():
        if entry["active"]:
            catalog[key] = parse(entry["versions"][entry["active"]]["source"])
    return catalog


def version_record(ctx):
    return {"by": ctx.owner, "at": datetime.now(timezone.utc).isoformat()}


def promote(ctx, entry, version):
    entry["active"] = version
    entry["revision"] += 1
    entry["changes"] = (entry["changes"] + [{"version": version, **version_record(ctx)}])[-50:]


def history(ctx, result=None, policy=None):
    def append(records):
        # Keep the receipt separate from the output. No rows, notes, requests or tokens.
        receipt = {key: result[key] for key in ("module", "digest", "report", "inputs", "steps", "status")}
        records[uuid4().hex] = {**receipt, **version_record(ctx), "limits": policy.model_dump(),
                                "max_page_size": policy.max_rows}
        while len(records) > 25:
            del records[next(iter(records))]

    records = edit(ctx, "runs", append if result else None)
    # The encrypted store already assigns an immutable ID, including to older runs.
    return [{**records[key], "run_id": key} for key in reversed(records)]


def describe(ctx, records):
    catalog = [{"definition": m.model_dump(), "digest": digest, "local": key in records}
               for key, (m, _, digest) in active(records).items()]
    example = Path(__file__).resolve().parents[2] / "docs/examples/quiet-index-consumers.json"
    source = None
    if ctx.admin and example.is_file():
        try:
            candidate = example.read_text(encoding="utf-8")
            parse(candidate)
            source = candidate
        except (OSError, ValueError, HTTPException):
            # A missing or incompatible optional example must not break the catalog.
            pass
    return {"modules": catalog, "runs": history(ctx), "admin": ctx.admin, "versions": records if ctx.admin else {},
            "example": source, "guidance": GUIDANCE, "recommendations": RECOMMENDATIONS,
            "blocks": {name: {"inputs": b.inputs, "output": b.output, "title": b.title, "help": b.help}
                       for name, b in BLOCKS.items()}}


def draft_plan(ctx, source):
    admin(ctx)
    plan = parse(source)
    module = plan[0]
    if module.metadata.id in builtins():
        invalid("metadata.id · Choose a new ID for a local copy of a bundled module.")
    for key in ("name", "description"):
        if not getattr(module.metadata, key).strip():
            invalid(f"metadata.{key} · Enter text other than spaces.")
    for i, component in enumerate(module.interface):
        if not component.title.strip():
            invalid(f"interface.{i}.title · Enter a title other than spaces.")
    return plan


def resolve_result(ctx, plan, inputs, *, report=None, draft=False, page=None):
    view = environment(ctx.directory)
    if not view["history"] or (report is not None and view["history"][0]["report"] != report):
        raise HTTPException(409, "Report changed. Reload evidence and run again.")
    # Bind page reads and publication to the whole bounded evidence, including
    # matches beyond page one. No stored result set or new receipt for paging.
    snapshot = hashlib.sha256(json.dumps(
        [ctx.scope, ctx.owner, draft, plan[2], inputs, view], sort_keys=True
    ).encode()).hexdigest()
    if page and snapshot != page.snapshot:
        raise HTTPException(409, "Evidence or inputs changed. Reload evidence and run again.")
    return {**execute(*plan, inputs, view, page=page), "snapshot": snapshot}


def published_plan(ctx, run):
    plan = active(edit(ctx, "modules", shared=True)).get(run.id)
    if not plan or run.digest != plan[2]:
        raise HTTPException(409, "This module changed or was disabled. Reload before running.")
    return plan


def preview(ctx, draft, publish=False):
    plan = draft_plan(ctx, draft.source)
    module, _, digest = plan
    key, version = module.metadata.id, module.metadata.version
    if not draft.inputs:
        invalid("Select the test inputs before running the module.")
    result = resolve_result(ctx, plan, draft.inputs, draft=True)
    # The review covers the exact ordered definition, report, results, inputs,
    # actor and catalog revision. Re-running validation cannot silently move the scope.
    existing = edit(ctx, "modules", shared=True).get(key, {})
    revision = existing.get("revision", 0)
    reviewed = hashlib.sha256(json.dumps([ctx.scope, ctx.owner, revision, result], sort_keys=True).encode()).digest()
    if not publish:
        return {"definition": module.model_dump(), "test": result, "review": ctx.cipher.encrypt(reviewed).decode()}
    try:
        if not draft.inputs or ctx.cipher.decrypt(draft.review.encode(), ttl=900) != reviewed:
            raise InvalidToken()
    except InvalidToken:
        raise HTTPException(409, "Evidence or definition changed, or review expired. Validate and test again.") from None

    def save(records):
        if records.get(key, {}).get("revision", 0) != revision:
            raise HTTPException(409, "The active version changed. Test the module again.")
        if sum(len(e["versions"]) for e in records.values()) >= 50:
            raise HTTPException(409, "This workspace has reached its 50-version limit.")
        entry = records.setdefault(key, {"versions": {}, "revision": 0, "changes": []})
        if version in entry["versions"]:
            raise HTTPException(409, "This version already exists. Choose a new version.")
        entry["versions"][version] = {"source": draft.source, "digest": digest, **version_record(ctx)}
        promote(ctx, entry, version)

    return describe(ctx, edit(ctx, "modules", save, shared=True))


def register(router, resolve, response):
    @router.get("/catalog")
    def catalog(request: Request):
        ctx = resolve(request)
        return response(describe(ctx, edit(ctx, "modules", shared=True)))

    @router.post("/catalog/run")
    def run(request: Request, run: Run):
        ctx = resolve(request)
        plan = published_plan(ctx, run)
        result = resolve_result(ctx, plan, run.inputs, report=run.report)
        result["runs"] = history(ctx, result, plan[0].policies)
        return response(result)

    @router.post("/catalog/validate")
    def validate(request: Request, draft: Draft):
        module, _, _ = draft_plan(resolve(request), draft.source)
        return response({"definition": module.model_dump(), "bindings": binding_choices(module)})

    @router.post("/catalog/page")
    def read_page(request: Request, page: Page):
        ctx = resolve(request)
        draft = page.source is not None
        plan = draft_plan(ctx, page.source) if draft else published_plan(ctx, page)
        if page.id != plan[0].metadata.id or page.digest != plan[2]:
            raise HTTPException(409, "Definition changed. Validate and test again.")
        result = resolve_result(ctx, plan, page.inputs, report=page.report, draft=draft, page=page)
        return response(result["outputs"][0])

    @router.post("/catalog/activate")
    def activate(request: Request, change: Activate):
        ctx = resolve(request)
        admin(ctx)

        def apply(records):
            entry = records.get(change.id)
            if not entry or change.revision != entry["revision"]:
                raise HTTPException(409, "Catalog changed. Reload before switching versions.")
            if change.version is not None:
                if change.version not in entry["versions"]:
                    invalid("Select an existing version.")
                parse(entry["versions"][change.version]["source"])
            promote(ctx, entry, change.version)

        return response(describe(ctx, edit(ctx, "modules", apply, shared=True)))

    @router.post("/catalog/{action}")
    def author(request: Request, action: Literal["test", "publish"], draft: Draft):
        return response(preview(resolve(request), draft, action == "publish"))
