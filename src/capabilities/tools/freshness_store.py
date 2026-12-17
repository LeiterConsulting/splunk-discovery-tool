"""Short-lived encrypted recovery handles. No Splunk results, credentials or raw tickets in the browser store."""

import hashlib
import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path

TTL_SECONDS = 600


class RecoveryStore:
    def __init__(self, root=Path("output/index_freshness"), clock=time.time):
        self.path = root / "recovery.sqlite3"
        self.clock = clock

    @staticmethod
    def scope(binding):
        return hashlib.sha256(json.dumps(binding).encode()).hexdigest()

    def _connect(self):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        return sqlite3.connect(self.path, timeout=3)

    def _prune(self, db):
        db.execute("""CREATE TABLE IF NOT EXISTS recovery (
            scope TEXT NOT NULL, run TEXT PRIMARY KEY, expires INTEGER NOT NULL, ticket TEXT NOT NULL
        )""")
        db.execute("DELETE FROM recovery WHERE expires <= ?", (int(self.clock()),))

    def remember(self, binding, request_id, ticket):
        """Atomically reserve Start. A second tab or replay may only poll the original ID."""
        with closing(self._connect()) as db, db:
            self._prune(db)
            key = hashlib.sha256(request_id.encode()).hexdigest()
            return db.execute("INSERT OR IGNORE INTO recovery VALUES (?,?,?,?)",
                              (self.scope(binding), key, int(request_id[:10]) + TTL_SECONDS, ticket)).rowcount == 1

    def tickets(self, binding, request_id=None):
        if not self.path.exists():
            return []
        with closing(self._connect()) as db, db:
            self._prune(db)
            if request_id is not None:
                key = hashlib.sha256(request_id.encode()).hexdigest()
                rows = db.execute("SELECT ticket FROM recovery WHERE scope=? AND run=?", (self.scope(binding), key))
            else:
                rows = db.execute("SELECT ticket FROM recovery WHERE scope=? ORDER BY rowid DESC LIMIT 32",
                                  (self.scope(binding),))
            return [row[0] for row in rows]
