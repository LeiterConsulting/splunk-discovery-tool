"""All workbench reads and writes use Discovery's resolved workspace."""
from dataclasses import dataclass
from pathlib import Path

from fastapi import APIRouter, Request, Query
from typing import Literal

from . import investigations as cases
from fastapi.responses import JSONResponse

from .environment import environment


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
        view = environment(context.directory)
        return response({**view, "suggestions": cases.suggestions(view)})

    @router.get("/knowledge")
    def knowledge(request: Request, topic: str = Query(min_length=1, max_length=160)):
        context = resolve(request)
        available = assets(context.directory)
        return response({"available": available is not None, "hits": cases.references(available, topic)})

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

    return router
