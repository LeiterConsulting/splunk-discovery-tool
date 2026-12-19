"""Read the Report Library's workspace membership without rewriting its catalog."""

import base64
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Set

CATALOG_FILENAME = "discovery_sessions.json"
_TIMESTAMP = re.compile(r"\d{8}_\d{6}")


@dataclass
class ReportCatalog:
    registered: Set[str] = field(default_factory=set)
    sessions: Set[str] = field(default_factory=set)
    scoped: bool = False

    @classmethod
    def read(cls, root: Path) -> "ReportCatalog":
        scoped = root.parent.name == "scopes"
        catalog = cls(scoped=scoped)
        path = (root.parent.parent if scoped else root) / CATALOG_FILENAME
        if not path.exists():
            return catalog
        if path.is_symlink():
            raise ValueError("Cannot read a linked Report Library catalog.")
        with path.open(encoding="utf-8") as handle:
            sessions = json.load(handle)
        if not isinstance(sessions, list):
            raise ValueError("Cannot read the Report Library catalog.")
        for session in sessions:
            if not isinstance(session, dict):
                continue
            scope = (str(session.get("scope_key") or "").strip() or "__global__")[:128]
            if scoped:
                if base64.urlsafe_b64encode(scope.encode()).decode().rstrip("=") != root.name:
                    continue
            elif scope != "__global__":
                continue
            stamp = str(session.get("timestamp") or "").strip()
            if not _TIMESTAMP.fullmatch(stamp):
                continue
            catalog.sessions.add(stamp)
            paths = session.get("report_paths")
            for value in paths if isinstance(paths, list) else ():
                name = Path(str(value or "")).name
                match = _TIMESTAMP.search(name)
                if match and match.group() == stamp:
                    catalog.registered.add(name)
        return catalog

    def includes(self, name: str) -> bool:
        if name in self.registered:
            return True
        # The library backfills v2 artifacts for known workspace sessions.
        # Only the global library reconstructs missing sessions from filenames.
        match = _TIMESTAMP.search(name) if name.startswith("v2_") else None
        return bool(match and (not self.scoped or match.group() in self.sessions))


@dataclass
class SourcePlan:
    reports: List[Path] = field(default_factory=list)
    other: List[Path] = field(default_factory=list)

    def report_signature(self) -> str:
        """Catch removals, replacements and backdated imports as well as new reports."""
        digest = hashlib.sha256()
        for path in sorted(self.reports):
            stat = path.stat()
            digest.update(json.dumps([path.name, stat.st_size, stat.st_mtime_ns]).encode())
        return digest.hexdigest()
