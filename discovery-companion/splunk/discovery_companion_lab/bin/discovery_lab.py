"""Durable claims for the single-search-head Discovery Companion pilot."""

import hashlib
import json
import os
import re
import sqlite3
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

REQUEST_ID = re.compile(r"([0-9]{10})-([0-9a-f]{32})", re.ASCII)
MAX_NEW_REQUEST_AGE = 600
MAX_REQUESTS_PER_CALLER = 32
MAX_REQUESTS = 128
RETAIN_SECONDS = 7 * 86400
SERVER_SECONDS = 45


class LabError(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


def request_time(request_id):
    match = REQUEST_ID.fullmatch(request_id) if isinstance(request_id, str) else None
    if match is None:
        raise LabError(400, "invalid_request_id")
    return int(match[1])


@dataclass(frozen=True)
class Claim:
    sid: str
    spec: dict
    access_digest: str
    cancel_state: str


class Ledger:
    def __init__(self, root, clock=time.time):
        self.root = Path(root)
        self.path = self.root / "requests.sqlite3"
        self.initialized = self.root / "initialized"
        self.clock = clock

    def connect(self):
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.initialized.exists() and (not self.path.exists() or not self.path.stat().st_size):
            raise LabError(503, "ledger_missing")
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
            if self.initialized.exists():
                self.path.unlink()
                raise LabError(503, "ledger_missing")
        return sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=3)

    @contextmanager
    def write(self):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "CREATE TABLE IF NOT EXISTS freshness_requests (owner TEXT NOT NULL, request_id TEXT NOT NULL, "
                "sid TEXT NOT NULL UNIQUE, claimed_at INTEGER NOT NULL, spec TEXT NOT NULL, access_digest TEXT NOT NULL, "
                "cancel_state TEXT NOT NULL DEFAULT '', PRIMARY KEY (owner, request_id))"
            )
            if not self.initialized.exists():
                db.commit()
                self.initialized.touch(mode=0o600, exist_ok=True)
                db.execute("BEGIN IMMEDIATE")
            yield db

    @staticmethod
    def find_in(db, owner, request_id):
        row = db.execute(
            "SELECT sid,spec,access_digest,cancel_state FROM freshness_requests WHERE owner=? AND request_id=?",
            (owner, request_id),
        ).fetchone()
        return Claim(row[0], json.loads(row[1]), row[2], row[3]) if row else None

    def claim(self, owner, request_id, spec, access_digest):
        issued = request_time(request_id)
        sid = "discovery_freshness_" + hashlib.sha256(f"v1\0{owner}\0{request_id}".encode()).hexdigest()[:40]
        with self.write() as db:
            now = int(self.clock())
            db.execute("DELETE FROM freshness_requests WHERE claimed_at<?", (now - RETAIN_SECONDS,))
            existing = self.find_in(db, owner, request_id)
            if existing:
                if existing.spec != spec:
                    raise LabError(409, "request_conflict")
                return existing, False
            if not now - MAX_NEW_REQUEST_AGE <= issued <= now + 30:
                raise LabError(422, "request_expired")
            total, owned = db.execute(
                "SELECT count(*), count(CASE WHEN owner=? THEN 1 END) FROM freshness_requests", (owner,)
            ).fetchone()
            if total >= MAX_REQUESTS or owned >= MAX_REQUESTS_PER_CALLER:
                raise LabError(429, "pilot_capacity")
            db.execute(
                "INSERT INTO freshness_requests(owner,request_id,sid,claimed_at,spec,access_digest) VALUES(?,?,?,?,?,?)",
                (owner, request_id, sid, now, json.dumps(spec, sort_keys=True), access_digest),
            )
        return Claim(sid, spec, access_digest, ""), True

    def find(self, owner, request_id):
        request_time(request_id)
        if not self.initialized.exists():
            return None
        if not self.path.exists() or not self.path.stat().st_size:
            raise LabError(503, "ledger_missing")
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='freshness_requests'").fetchone():
                return None  # Phase 1 can be the last writer of this database.
            return self.find_in(db, owner, request_id)

    def cancel(self, owner, request_id, confirmed=False):
        with self.write() as db:
            db.execute(
                "UPDATE freshness_requests SET cancel_state=? WHERE owner=? AND request_id=? AND cancel_state != 'confirmed'",
                ("confirmed" if confirmed else "requested", owner, request_id),
            )
            return self.find_in(db, owner, request_id)
