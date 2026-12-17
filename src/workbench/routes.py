"""All workbench reads and writes use Discovery's resolved workspace."""
from dataclasses import dataclass
from pathlib import Path

from fastapi import APIRouter, Request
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


def routes(resolve):
    router = APIRouter(prefix="/api/modules/workbench")

    @router.get("")
    def overview(request: Request):
        context = resolve(request)
        return response(environment(context.directory))

    return router
