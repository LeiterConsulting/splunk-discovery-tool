"""Private, versioned analyst decisions. No notes are placed in reports, KB or model context."""

import hashlib
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from cryptography.fernet import InvalidToken
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from chat_comparison import activity_record


class Target(BaseModel, extra="forbid"):
    earlier: str = Field(pattern=r"^[0-9]{8}_[0-9]{6}$")
    later: str = Field(pattern=r"^[0-9]{8}_[0-9]{6}$")
    index: str = Field(min_length=1, max_length=256)


Rating = Literal["Supported", "Incomplete", "Contradicted"]


class Amendment(Target):
    revision: int = Field(ge=0, le=2147483647)
    evidence: tuple[str, str]
    ratings: tuple[Rating, Rating]
    action: Literal["Keep monitoring", "Pause pending verification", "Escalate for review"]
    note: str = Field(min_length=1, max_length=1600)
    question: str = Field(default="", max_length=1600)
    # A private snapshot of the analyst's observations, never a verification receipt.
    observations: str = Field(default="", max_length=6000)


def digest(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def version(snapshot):
    return digest([snapshot.timestamp, snapshot.filename, snapshot.partial, snapshot.blueprint])


class Journal:
    """Only opaque selectors and sequence numbers are indexed. Transactions serialize amendments."""

    def __init__(self, path, cipher, owner, scope):
        self.path = Path(path)
        self.cipher = cipher
        self.partition = digest([owner, scope])

    def open(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(self.path, timeout=3)
        db.execute("""CREATE TABLE IF NOT EXISTS decisions (
            partition TEXT, subject TEXT, revision INTEGER, body BLOB,
            PRIMARY KEY(partition, subject, revision))""")
        return db

    def _decode(self, body, key, revision):
        item = json.loads(self.cipher.decrypt(body))
        if (item.pop("partition") != self.partition or digest(item["target"]) != key or
                item["revision"] != revision):
            raise InvalidToken
        return item

    def history(self, target, before=None):
        key = digest(target)
        with closing(self.open()) as db:
            rows = db.execute("""SELECT revision, body FROM decisions
                WHERE partition=? AND subject=? AND revision<? ORDER BY revision DESC LIMIT 20""",
                              (self.partition, key, before or 2147483648)).fetchall()
        return [self._decode(body, key, revision) for revision, body in rows]

    def append(self, target, update, records):
        key = digest(target)
        with closing(self.open()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            head = db.execute("""SELECT revision, body FROM decisions
                WHERE partition=? AND subject=? ORDER BY revision DESC LIMIT 1""", (self.partition, key)).fetchone()
            latest = head[0] if head else 0
            if latest != update.revision:
                raise HTTPException(409, "A newer decision is available. Review it before saving an amendment.")
            if head:
                self._decode(head[1], key, latest)
            item = {"partition": self.partition, "target": target, "revision": latest + 1,
                    "saved": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "question": update.question.strip(), "observations": update.observations.strip(),
                    "action": update.action, "note": update.note.strip(), "ratings": update.ratings,
                    "evidence": update.evidence, "records": records}
            encrypted = self.cipher.encrypt(json.dumps(item).encode())
            db.execute("INSERT INTO decisions VALUES(?,?,?,?)", (self.partition, key, latest + 1, encrypted))

    def recent(self, page):
        """List only this writer's latest decisions. Reopening still requires both authorized reports."""
        with closing(self.open()) as db:
            rows = db.execute("""SELECT subject, revision, body FROM decisions
                WHERE rowid IN (SELECT MAX(rowid) FROM decisions WHERE partition=? GROUP BY subject)
                ORDER BY rowid DESC LIMIT 21 OFFSET ?""", (self.partition, 20 * page)).fetchall()
        entries = []
        for key, revision, body in rows[:20]:
            item = self._decode(body, key, revision)
            entries.append({k: item[k] for k in ("target", "action", "revision", "saved")})
        return {"entries": entries, "more": len(rows) > 20}


def routes(resolve, snapshots, journal):
    router = APIRouter(prefix="/api/discovery/decisions")

    def run(request, query, save=False, before=None):
        ctx = resolve(request)
        if query.earlier >= query.later:
            raise HTTPException(422, "Choose two distinct reports in chronological order.")
        target = Target(**query.model_dump(include=set(Target.model_fields))).model_dump()
        try:
            pair = snapshots(ctx.directory, query.earlier, query.later)
            revisions = [version(s) for s in pair]
            records = [{**activity_record(s, query.index), "revision": revision, "workspace": ctx.scope}
                       for s, revision in zip(pair, revisions)]
        except (ValueError, OSError, RecursionError):
            raise HTTPException(404, "The selected reports could not be reopened.") from None
        if not any(r["state"] == "present" for r in records):
            raise HTTPException(404, "No matching index record in this selection.")
        try:
            store = journal(ctx)
            if save:
                if list(query.evidence) != revisions:
                    raise HTTPException(409, "The saved evidence changed. Refresh the reports before deciding.")
                if not query.note.strip() or any(
                    rating == "Supported" and (r["state"] != "present" or r["count"] is None)
                    for rating, r in zip(query.ratings, records)
                ):
                    raise HTTPException(422, "Check the reason and the evidence for each supported count.")
                store.append(target, query, records)
            entries = store.history(target, before)
        except (InvalidToken, sqlite3.Error, OSError, ValueError, KeyError):
            raise HTTPException(503, "Decision history is unavailable. Reopen it before retrying.") from None
        return {"workspace": ctx.scope, "target": target, "evidence": revisions, "entries": entries}

    @router.get("/recent")
    def recent(request: Request, page: int = 0):
        ctx = resolve(request)
        if page < 0 or page > 1000000:
            raise HTTPException(422, "Choose a valid page.")
        try:
            return {**journal(ctx).recent(page), "workspace": ctx.scope}
        except (InvalidToken, sqlite3.Error, OSError, ValueError, KeyError):
            raise HTTPException(503, "Decision history is unavailable.") from None

    @router.post("/history")
    def history(request: Request, query: Target, before: int | None = None):
        return run(request, query, before=before)

    @router.post("/save")
    def save(request: Request, query: Amendment):
        return run(request, query, save=True)

    return router
