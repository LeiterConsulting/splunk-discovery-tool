"""Workspace publication, with immutable local versions and explicit promotion."""
import hashlib
import json
from datetime import datetime, timezone
from typing import Literal
from uuid import uuid4

from cryptography.fernet import InvalidToken
from fastapi import HTTPException, Request
from pydantic import Field

from .environment import environment
from .investigations import edit
from .modules import (BLOCKS, ID, MAX_DEFINITION, VERSION, Strict, builtins, execute,
                      invalid, parse)


class Run(Strict):
    id: ID
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    report: str = Field(max_length=100)
    inputs: dict[ID, str] = Field(max_length=2)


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
        records[uuid4().hex] = {**receipt, **version_record(ctx), "limits": policy.model_dump()}
        while len(records) > 25:
            del records[next(iter(records))]

    records = edit(ctx, "runs", append if result else None)
    return list(reversed(records.values()))


def describe(ctx, records):
    catalog = [{"definition": m.model_dump(), "digest": digest, "local": key in records}
               for key, (m, _, digest) in active(records).items()]
    return {"modules": catalog, "runs": history(ctx), "admin": ctx.admin, "versions": records if ctx.admin else {},
            "blocks": {name: {"inputs": b.inputs, "output": b.output} for name, b in BLOCKS.items()}}


def preview(ctx, draft, publish=False):
    admin(ctx)
    module, order, digest = parse(draft.source)
    key, version = module.metadata.id, module.metadata.version
    if key in builtins():
        invalid("Choose a new ID for a local copy of a bundled module.")
    view = environment(ctx.directory)
    choices = {k: view["apps" if v.type == "app" else "indexes"] for k, v in module.inputs.items()}
    if not all(choices.values()):
        raise HTTPException(409, "Run discovery to supply test inputs for this module.")
    inputs = draft.inputs or {k: values[0] for k, values in choices.items()}
    result = execute(module, order, digest, inputs, view)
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
        plan = active(edit(ctx, "modules", shared=True)).get(run.id)
        if not plan or run.digest != plan[2]:
            raise HTTPException(409, "This module changed or was disabled. Reload before running.")
        view = environment(ctx.directory)
        if not view["history"] or view["history"][0]["report"] != run.report:
            raise HTTPException(409, "Report changed. Reload before running.")
        result = execute(*plan, run.inputs, view)
        result["runs"] = history(ctx, result, plan[0].policies)
        return response(result)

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
