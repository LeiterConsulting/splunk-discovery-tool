"""All workbench reads and writes use Discovery's resolved workspace."""
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import catalog, investigations as cases
from .comparison import compare
from .environment import environment


class KnowledgeQuery(BaseModel, extra="forbid"):
    topic: str = Field(min_length=1, max_length=160)


class Comparison(BaseModel, extra="forbid"):
    earlier: str = Field(pattern="^[a-f0-9]{64}$")
    latest: str = Field(pattern="^[a-f0-9]{64}$")
    app: str = Field(default="", max_length=160)
    index: str = Field(default="", max_length=160)


@dataclass(frozen=True)
class Context:
    directory: Path
    scope: str
    owner: str
    admin: bool
    cipher: object


def response(data):
    return JSONResponse(data, headers={"Cache-Control": "no-store"})


def routes(resolve, assets):
    router = APIRouter(prefix="/api/modules/workbench")

    @router.get("")
    def overview(request: Request):
        context = resolve(request)
        view = environment(context.directory, include_impact=True)
        return response({**view, "suggestions": cases.suggestions(view)})

    @router.post("/knowledge")
    def knowledge(request: Request, query: KnowledgeQuery):
        context = resolve(request)
        available = assets(context.directory)
        return response({"available": available is not None, "hits": cases.references(available, query.topic)})

    @router.post("/compare")
    def compare_reports(request: Request, query: Comparison):
        return response(compare(resolve(request).directory, **query.model_dump()))

    @router.get("/cases")
    def investigations(request: Request):
        return response({"cases": cases.ordered(cases.edit(resolve(request), "cases"))})

    @router.post("/cases")
    def pin(request: Request, item: cases.Pin):
        context = resolve(request)
        return response(cases.observe(context, item, environment(context.directory)))

    @router.post("/cases/{key}/{action}")
    def update(request: Request, key: str, action: Literal["close", "reopen", "remove"], change: cases.Revision):
        def apply(records):
            case = cases.require_current(records, key, change.revision)
            if action == "remove":
                del records[key]
            else:
                case["closed"] = action == "close"
                case["revision"] += 1
        return response({"cases": cases.ordered(cases.edit(resolve(request), "cases", apply))})

    catalog.register(router, resolve, response)
    return router
