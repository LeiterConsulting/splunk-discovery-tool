"""Private reviewer notes and numeric snapshots, never authoritative evidence.

The caller supplies these records. No saved state feeds a search, profile, report,
knowledge library or model. The installed manifest limits which fields can be kept.
"""
from contextlib import nullcontext
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import secrets
from typing import Annotated, Literal

from cryptography.fernet import InvalidToken
from fastapi import HTTPException
from pydantic import BaseModel, Field, field_validator

from capabilities import evidence
from incognito.vault import file_lock, write_private_file


ROOT = Path("output") / ".plugin-cases"
MAX_BYTES = 512 * 1024
EPOCH_LIMIT = 32503680000
Epoch = Annotated[int, Field(gt=0, lt=EPOCH_LIMIT)]
Value = Annotated[int | float, Field(ge=0, le=2**53 - 1)] | None


class Record(BaseModel, extra="forbid", strict=True):
    state: Literal["Unreviewed", "Supported", "Unavailable", "Confirmed absent", "Conflicts"]
    reference: str = Field(max_length=64, pattern=r"^[a-zA-Z0-9_.:/-]*$")

    @field_validator("reference")
    @classmethod
    def record_id(cls, value):
        if re.search(r"(?i)[a-f0-9]{20}/", value):
            raise ValueError("Use a record ID only.")
        return value


class Decision(BaseModel, extra="forbid", strict=True):
    records: list[Record] = Field(min_length=1, max_length=32)
    owner: str = Field(max_length=96)
    rationale: str = Field(max_length=512)
    closed: bool

    @field_validator("owner", "rationale")
    @classmethod
    def note(cls, value):
        if (not value.isprintable()
                or re.search(r"(?i)\||[a-f0-9]{20}/|\breview_code\b|\b(index|sourcetype|source|host)\s*=", value)):
            raise ValueError("Use short notes only.")
        return value

    def validate_for(self, pack, reading):
        if len(self.records) != len(pack["investigation"]["requirements"]):
            raise ValueError("Review each requirement.")
        if self.closed and not (
            self.owner.strip() and self.rationale.strip()
            and all(r.state == "Supported" and r.reference for r in self.records)
            and reading.status == "observed" and reading.complete and reading.comparison == "match"
            and reading.primary.get("match_count")
            and (reading.cadence_minutes is None
                 or reading.latest_epoch - reading.earliest_epoch >= reading.cadence_minutes * 60)
        ):
            raise ValueError("Keep this investigation open.")


class Reading(BaseModel, extra="forbid", strict=True, allow_inf_nan=False):
    checked_at: str = Field(max_length=40, pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.+-]+Z?$")
    timestamp: str | None = Field(pattern=r"^[0-9]{8}_[0-9]{6}$")
    request_id: str = Field(pattern=r"^([a-f0-9]{32})?$")
    earliest_epoch: Epoch | None
    latest_epoch: Epoch | None
    cadence_minutes: Annotated[int, Field(ge=1, le=43200)] | None
    status: Literal["observed", "gap", "stale", "partial", "unknown", "out_of_scope"]
    complete: bool
    primary: dict[str, Value] = Field(max_length=16)
    native: dict[str, Value] = Field(max_length=32)
    comparison: Literal["match", "different", "unverified"]
    prior: Decision | None = None

    def validate_for(self, pack):
        checked = datetime.fromisoformat(self.checked_at.replace("Z", "+00:00"))
        if checked.tzinfo is None or self.complete != (self.status in {"observed", "gap", "stale"}):
            raise ValueError("Check the reading time and status.")
        events = pack["kind"] == "events"
        start, end = self.earliest_epoch, self.latest_epoch
        duration = 0
        if events:
            if start is None or end is None or end > checked.timestamp():
                raise ValueError("Supply the exact requested window.")
            duration = end - start
            if not (3600 <= duration <= 30 * 86400 and duration % 3600 == 0):
                raise ValueError("Invalid event window.")
        elif any(v is not None for v in (start, end, self.cadence_minutes)):
            raise ValueError("Settings snapshots have no window or cadence.")

        # A partial search may have no usable aggregate or different bounds.
        # Retain that distinction without promoting it to a complete measurement.
        rows = [self.primary] if self.primary else []
        summary = evidence.summarize(pack, rows, complete=self.complete, window_seconds=duration,
                                     paged=bool(self.request_id), cadence_minutes=self.cadence_minutes)
        if self.primary and not summary["sample_rows"]:
            raise ValueError("Unexpected numeric fields.")
        if self.complete and (summary["status"] != self.status or (events and (
                self.primary.get("earliest_epoch") != start or self.primary.get("latest_epoch") != end))):
            raise ValueError("Inconsistent measurement.")
        self._validate_comparison(pack)
        if self.prior:
            self.prior.validate_for(pack, self)

    def _validate_comparison(self, pack):
        if self.comparison == "unverified":
            if self.native:
                raise ValueError("Unverified rows cannot be retained.")
            return
        if not self.complete or not self.native.get("observed_at_epoch"):
            raise ValueError("Missing comparison.")
        fields = {"match_count"}
        if pack["kind"] == "events":
            fields.update(("earliest_epoch", "latest_epoch", "newest_event_epoch"))
            if (self.native.get("earliest_epoch"), self.native.get("latest_epoch")) != (
                    self.earliest_epoch, self.latest_epoch):
                raise ValueError("Different native window.")
        else:
            fields.update(("inspected_count", "checked_count"))
            if "range" in pack:
                fields.update((pack["range"]["min"], pack["range"]["max"]))
            if (self.primary["inspected_count"] >= pack["input_limit"]
                    or (self.native.get("inspected_count") or 0) >= pack["input_limit"]):
                raise ValueError("Capped native inventory.")
        columns = pack["verification"]["columns"]
        expected = fields | {"observed_at_epoch"} | {c["field"] for c in columns}
        if self.native.keys() != expected:
            raise ValueError("Unexpected native fields.")
        times = {"newest_event_epoch", "observed_at_epoch"} | {c["field"] for c in columns if c["type"] == "time"}
        for key, value in self.native.items():
            if value is not None and (value >= EPOCH_LIMIT if key in times else type(value) is not int):
                raise ValueError("Invalid numeric field.")
        if self.native["match_count"] is None or any(
                self.native[c["field"]] is None for c in columns if c["type"] == "count"):
            raise ValueError("Missing native counts.")
        parts = [self.native[c["field"]] for c in columns if c.get("part")]
        if parts and sum(parts) != self.native["match_count"]:
            raise ValueError("Inconsistent native breakdown.")
        matches = all(
            self.primary.get(k) == self.native[k]
            or (k == "newest_event_epoch" and self.primary.get(k) is not None and self.native[k] is not None
                and abs(self.primary[k] - self.native[k]) <= 0.000001)
            for k in fields
        )
        if matches != (self.comparison == "match"):
            raise ValueError("Inconsistent comparison.")


class Case(Decision):
    readings: list[Reading] = Field(min_length=1, max_length=16)


class Clear(BaseModel, extra="forbid", strict=True):
    revision: str = Field(pattern=r"^[a-f0-9]{64}$")


class Save(Clear):
    cases: dict[str, Case] = Field(max_length=32)

    def validate_for(self, manifest):
        packs = {pack["id"]: pack for pack in manifest["packs"]}
        for key, case in self.cases.items():
            pack = packs.get(key)
            if not pack or not pack.get("investigation"):
                raise ValueError("Unknown check.")
            for reading in case.readings:
                reading.validate_for(pack)
            case.validate_for(pack, case.readings[-1])


async def change(request, manifest):
    if request.method == "GET":
        return None
    body = bytearray()
    async for data in request.stream():
        if len(body) + len(data) > MAX_BYTES:
            raise HTTPException(413, "The investigation set is too large.")
        body.extend(data)
    try:
        if request.method == "DELETE":
            return Save(revision=Clear.model_validate_json(body).revision, cases={})
        update = Save.model_validate_json(body)
        update.validate_for(manifest)
        return update
    except (ValueError, OverflowError):
        # Never echo notes, raw rows or rejected query text in validation errors.
        raise HTTPException(422, "Check the measurements, references and notes. Omit queries and review codes.") from None


def access(cipher, binding, update, guard):
    """Replace only the expected revision. Clearing keeps an empty revision to fence stale tabs."""
    partition = hashlib.sha256(json.dumps(binding, sort_keys=True).encode()).hexdigest()
    path = ROOT / (partition + ".enc")
    try:
        # Opt-in only. Reading an empty set does not even create a lock file.
        if update is not None:
            ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
        with file_lock(path.with_suffix(".lock")) if update is not None else nullcontext():
            if path.exists():
                stored = json.loads(cipher.decrypt(path.read_bytes()))
                if stored.pop("partition") != partition:
                    raise InvalidToken
                current = Save.model_validate(stored)
            else:
                initial = hashlib.sha256(("empty:" + partition).encode()).hexdigest()
                current = Save(revision=initial, cases={})
            guard()
            if update is not None:
                if update.revision != current.revision:
                    raise HTTPException(409, "The investigation or connection changed. Reload before saving.")
                current = Save(revision=secrets.token_hex(32), cases=update.cases)
                payload = {"partition": partition, **current.model_dump(exclude_unset=True)}
                write_private_file(path, cipher.encrypt(json.dumps(payload, allow_nan=False).encode()))
            return current.model_dump(exclude_unset=True)
    except (OSError, InvalidToken, ValueError, KeyError, TypeError):
        raise HTTPException(503, "Private investigations are unavailable. Check storage and the configuration key.") from None
