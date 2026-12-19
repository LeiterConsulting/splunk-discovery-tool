"""Explicit, private notes and evidence checkpoints. No model or tool execution."""
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from cryptography.fernet import InvalidToken
from fastapi import HTTPException
from pydantic import BaseModel, Field

from incognito.vault import file_lock, write_private_file


class Pin(BaseModel, extra="forbid"):
    report: str = Field(max_length=100)
    app: str = Field(default="", max_length=160)
    index: str = Field(default="", max_length=160)
    note: str = Field(default="", max_length=1500)
    id: str = Field(default="", max_length=32)
    revision: int = Field(default=0, ge=0)


class Revision(BaseModel, extra="forbid"):
    revision: int = Field(ge=1)


def storage(ctx, collection, shared=False):
    binding = [collection, ctx.scope, None if shared else ctx.owner]
    return Path("output/workbench") / (hashlib.sha256(json.dumps(binding).encode()).hexdigest() + ".enc")


def edit(ctx, collection, mutate=None, *, shared=False):
    path = storage(ctx, collection, shared)
    try:
        with file_lock(path.with_suffix(".lock")):
            records = {}
            if path.exists():
                payload = json.loads(ctx.cipher.decrypt(path.read_bytes()))
                if payload["binding"] != path.stem:
                    raise InvalidToken()
                records = payload["records"]
            if mutate:
                mutate(records)
                write_private_file(path, ctx.cipher.encrypt(json.dumps({"binding": path.stem, "records": records}).encode()))
            return records
    except (OSError, InvalidToken, ValueError, KeyError):
        raise HTTPException(503, "Cannot open local records. Check the configuration key and storage.") from None


def ordered(records):
    return sorted(records.values(), key=lambda c: c["updated"], reverse=True)


def require_current(records, key, revision):
    if key not in records or records[key]["revision"] != revision:
        raise HTTPException(409, "This investigation changed. Reload before saving.")
    return records[key]


def observe(ctx, pin, view):
    if not view["history"] or view["history"][0]["report"] != pin.report:
        raise HTTPException(409, "New evidence is available. Reload and review the latest report.")
    if not (pin.index or pin.app) or (pin.index and pin.index not in view["indexes"]) or (
            pin.app and pin.app not in view["apps"]):
        raise HTTPException(400, "Select an application or index in the current report.")
    latest = view["history"][0]
    rows = [o for o in view["objects"] if (not pin.app or o["app"] == pin.app) and
            (not pin.index or pin.index in o["direct"] or pin.index in o["via"])]
    now = datetime.now(timezone.utc).isoformat()
    key = pin.id or uuid4().hex

    def append(records):
        if pin.id:
            case = require_current(records, pin.id, pin.revision)
            if (case["index"], case["app"]) != (pin.index, pin.app) or case["closed"]:
                raise HTTPException(409, "Reopen the original scope to add evidence.")
        else:
            if len(records) >= 100:
                raise HTTPException(409, "Remove an old investigation before adding another.")
            case = records[key] = {"id": key, "app": pin.app, "index": pin.index,
                                   "revision": 0, "closed": False, "timeline": []}
        if len(case["timeline"]) >= 25:
            raise HTTPException(409, "This timeline is full. Start another investigation.")
        case["revision"] += 1
        case["updated"] = now
        case["timeline"].append({"report": pin.report, "at": latest["at"], "saved": now,
                                 "activity": latest["indexes"].get(pin.index), "objects": len(rows),
                                 "unresolved": sum(bool(o["gaps"]) for o in rows),
                                 "partial": bool(view["warnings"]), "note": pin.note.strip()})

    return {"id": key, "cases": ordered(edit(ctx, "cases", append))}


def suggestions(view):
    if not view["history"]:
        return []
    current, *past = view["history"]
    references = Counter()
    enabled = Counter()
    for obj in view["objects"]:
        indexes = set(obj["direct"]).union(obj["via"])
        references.update(indexes)
        if obj["kind"] == "saved_searches" and obj["disabled"] is False:
            enabled.update(indexes)
    result = []
    for name, row in current["indexes"].items():
        previous = past[0]["indexes"].get(name, {}) if past else {}
        if row["state"] != "quiet" and not (row["state"] == "active" and previous.get("state") == "quiet"):
            continue
        label = "Resumed" if row["state"] == "active" else "Went quiet" if previous.get("state") == "active" else "Quiet"
        result.append({"index": name, "reason": label, "impact": references[name], "enabled_searches": enabled[name]})
    return sorted(result, key=lambda r: (-r["impact"], r["index"]))[:5]


def references(assets, topic):
    """Require exact tokens. A document match must never become a measurement."""
    if not topic:
        return []
    pattern = re.compile(r"(?<![\w.-])" + re.escape(topic) + r"(?![\w.-])", re.I)
    hits = []
    for asset in assets or []:
        if not isinstance(asset, dict) or asset.get("library_status") != "checked_in":
            continue
        for field in ("title", "tags", "focus_terms", "summary"):
            if pattern.search(str(asset.get(field, ""))[:4000]):
                hits.append({"title": str(asset.get("title", ""))[:180], "matched": field,
                             "updated": asset.get("updated_at"), "type": asset.get("asset_type"),
                             "summary": str(asset.get("summary") or "")[:320]})
                break
    return sorted(hits, key=lambda h: str(h["updated"]), reverse=True)[:5]
