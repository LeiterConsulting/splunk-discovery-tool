"""Bind source-provided report timing to a particular workspace and saved file."""

import hashlib
import json
import os
import re
import stat
from datetime import datetime, timezone
from os import stat_result
from pathlib import Path


_INSTANT = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,6})?)?"
    r"(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
_CLOCK = re.compile(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]")
_PRIVATE = re.compile(
    r"mcp-host:|__\w+__|[a-z0-9_-]{40,}|\b(?:bearer|password|token|secret|api[ _-]?key)\b",
    re.IGNORECASE,
)


def _label(value, scope_key: str) -> str:
    """Accept short, human-readable labels only, never paths, URLs or workspace keys."""
    if not isinstance(value, str) or not value.isprintable() or len(value) > 128:
        raise ValueError("Invalid report scope")
    label = value.strip()
    if (not label or label == scope_key or _PRIVATE.search(label)
            or not all(c.isalnum() or c in " .,:_-·–—()[]'&+" for c in label)):
        raise ValueError("Invalid report scope")
    return label


def workspace_label(session: dict, scope_key: str) -> str:
    for field in ("scope_label", "active_mcp_config_name"):
        try:
            return _label(session.get(field), scope_key)
        except ValueError:
            continue
    return "Current workspace"


def _utc(value: str) -> datetime:
    if not isinstance(value, str) or not _INSTANT.fullmatch(value):
        raise ValueError("Expected an ISO timestamp with a timezone")
    try:
        return datetime.fromisoformat(value).astimezone(timezone.utc)
    except OverflowError as exc:
        raise ValueError("Timestamp outside UTC range") from exc


def briefing_cutoff(value) -> str | None:
    """Normalize an explicit decision deadline to UTC, at the reader's minute precision."""
    try:
        instant = _utc(value)
    except ValueError:
        return None
    if instant.second or instant.microsecond or value.endswith("-00:00"):
        return None  # Never silently round a deadline or assume an unknown offset.
    return instant.isoformat().replace("+00:00", "Z")


def _metadata(scope_key, source_scope, start, end, kind, time_utc) -> dict:
    if not isinstance(scope_key, str) or not scope_key.strip():
        raise ValueError("Missing workspace")
    if kind not in ("observation", "collection") or (kind == "collection" and end is None):
        raise ValueError("Invalid observation kind or missing collection window")
    first = _utc(start) if start is not None else None
    last = _utc(end) if end is not None else None
    if last and (not first or last < first):
        raise ValueError("Invalid observation window")
    result = {
        "source_scope": _label(source_scope, scope_key),
        "kind": kind,
        "start": first.isoformat().replace("+00:00", "Z") if first else None,
        "end": last.isoformat().replace("+00:00", "Z") if last else None,
    }
    if time_utc is not None:
        if first or not isinstance(time_utc, str) or not _CLOCK.fullmatch(time_utc):
            raise ValueError("A UTC clock reading must be HH:MM without a date")
        result["time_utc"] = time_utc
    return result


def _revision(info: stat_result) -> list[int]:
    # Times here detect changes only. Neither timestamp dates the evidence.
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Expected a regular report file")
    # On Windows a path stat can expose creation time as ctime while fstat
    # exposes change time. Match the creation time in existing path receipts
    # on both sides. POSIX receipts still track metadata changes.
    stamp = info.st_ctime_ns
    if os.name == "nt":
        stamp = getattr(info, "st_birthtime_ns", stamp)
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, stamp]


def catalog_tag(*, scope_key: str, name: str, file_stat: stat_result) -> str:
    """Expose an equality check for an untimed report without exposing its stat fields."""
    identity = ["report-catalog-v1", scope_key, name, _revision(file_stat)]
    return hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()


def _collection_digest(path: Path, original: dict, expected: list[int]) -> str:
    """Bind bytes and original provenance together. The private catalog must be trusted."""
    digest = hashlib.sha256(json.dumps(original, sort_keys=True, separators=(",", ":")).encode())
    digest.update(b"\0")

    def open_report(name, flags):
        return os.open(name, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))

    with open(path, "rb", opener=open_report) as stream:
        if _revision(os.fstat(stream.fileno())) != expected:
            raise ValueError("Report changed before verification")
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
        if _revision(os.fstat(stream.fileno())) != expected or _revision(path.lstat()) != expected:
            raise ValueError("Report changed during verification")
    return digest.hexdigest()


def restored_revision(path: Path, record: dict, *, scope_key: str) -> list[int] | None:
    """Revalidate a relocated collection once at startup. Never infer missing receipts."""
    if (not isinstance(record, dict) or record.get("kind") != "collection"
            or record.get("scope_key") != scope_key or record.get("name") != path.name):
        return None
    original = dict(record)
    digest = original.pop("collection_sha256", None)
    prior = original.get("revision")
    if (not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest)
            or not isinstance(prior, list) or len(prior) != 5 or not all(type(n) is int for n in prior)):
        return None
    current = _revision(path.lstat())
    if current == prior or current[2] != prior[2]:
        return None
    return current if _collection_digest(path, original, current) == digest else None


def make_observation(path, *, scope_key, source_scope, start=None, end=None,
                     kind="observation", time_utc=None) -> dict:
    """Create a private manifest entry from explicit timing, never from a file timestamp."""
    path = Path(path)
    data = _metadata(scope_key, source_scope, start, end, kind, time_utc)
    record = {**data, "scope_key": scope_key, "name": path.name, "revision": _revision(path.lstat())}
    if kind == "collection":
        record["collection_sha256"] = _collection_digest(path, record, record["revision"])
    return record


def verified_observation(record, *, scope_key: str, name: str, file_stat: stat_result) -> dict | None:
    """Return only validated display fields. Old, changed and malformed entries have no timing."""
    if not isinstance(record, dict) or record.get("scope_key") != scope_key or record.get("name") != name:
        return None
    try:
        if record.get("revision") != _revision(file_stat):
            return None
        return _metadata(scope_key, record.get("source_scope"), record.get("start"), record.get("end"),
                         record.get("kind"), record.get("time_utc"))
    except ValueError:
        return None
