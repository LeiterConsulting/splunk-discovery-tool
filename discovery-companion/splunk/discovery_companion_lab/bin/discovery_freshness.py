"""Bounded Index Freshness runs and native completion receipts."""

import re
import time
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation

from discovery_access import INDEX
from discovery_lab import LabError, SERVER_SECONDS

TEMPLATE = "index-event-activity@1"
MAX_WINDOW_SECONDS = 86400
PENDING = {"QUEUED", "PARSING", "RUNNING", "FINALIZING", "PAUSE"}
UTC_SECOND = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", re.ASCII)


def utc(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat().replace("+00:00", "Z")


def epoch(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Missing time zone")
    return parsed.timestamp()


def request_spec(args, now=time.time):
    index = args["index"]
    if not isinstance(index, str) or INDEX.fullmatch(index) is None:
        raise LabError(400, "invalid_index")
    try:
        start, end = (args[key] for key in ("earliest_utc", "latest_utc"))
        if not UTC_SECOND.fullmatch(start) or not UTC_SECOND.fullmatch(end):
            raise ValueError
        earliest, latest = int(epoch(start)), int(epoch(end))
        limit = args["max_runtime_seconds"]
        if not re.fullmatch(r"[1-9][0-9]?", str(limit)):
            raise ValueError
        limit = int(limit)
    except (ValueError, TypeError, OverflowError) as exc:
        raise LabError(400, "invalid_bounds") from exc
    if earliest < 1 or latest > now() or not 0 < latest - earliest <= MAX_WINDOW_SECONDS or limit > SERVER_SECONDS:
        raise LabError(400, "invalid_bounds")
    return {"index": index, "earliest": earliest, "latest": latest, "max_runtime_seconds": limit}


def search_text(index):
    if not INDEX.fullmatch(index):
        raise ValueError("Index must be an exact native identifier")
    return f'search index="{index}" splunk_server=local | stats count AS event_count max(_time) AS latest_event_at'


def dispatch_fields(spec, sid):
    return {
        "id": sid, "search": search_text(spec["index"]), "exec_mode": "normal",
        "earliest_time": str(spec["earliest"]), "latest_time": str(spec["latest"]),
        "max_time": str(spec["max_runtime_seconds"]), "allow_partial_results": "false",
        "enable_lookups": "false", "sample_ratio": "1",
    }


def diagnostics_ok(messages):
    return isinstance(messages, list) and all(
        isinstance(message, dict) and message.get("type") in {"INFO", "DEBUG"} for message in messages
    )


def verify_completion(job, claim):
    spec = claim.spec
    if job.get("isFinalized") in (True, "1"):
        return "search_finalized"
    if job.get("dispatchState") != "DONE" or job.get("isFailed") in (True, "1"):
        return "search_failed"
    if (job.get("isDone") not in (True, "1") or job.get("isFailed") not in (False, "0")
            or job.get("isFinalized") not in (False, "0") or job.get("isRealTimeSearch") not in (False, "0")):
        return "completion_unverified"
    try:
        if (epoch(job["earliestTime"]), epoch(job["latestTime"])) != (spec["earliest"], spec["latest"]):
            return "window_mismatch"
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
        return "completion_unverified"
    request = job.get("request")
    if not isinstance(request, dict) or any(str(request.get(k)) != v for k, v in dispatch_fields(spec, claim.sid).items()):
        return "bounds_unverified"
    if job.get("search") != search_text(spec["index"]):
        return "bounds_unverified"
    if not diagnostics_ok(job.get("messages")):
        return "completion_unverified"
    if str(job.get("resultCount")) != "1":
        return "invalid_aggregate"
    return None


def aggregate(payload, spec):
    rows = payload.get("results")
    if payload.get("preview") is not False or not isinstance(rows, list) or len(rows) != 1:
        raise LabError(502, "invalid_aggregate")
    if not diagnostics_ok(payload.get("messages")):
        raise LabError(502, "completion_unverified")
    if not isinstance(rows[0], dict) or any(k not in {"event_count", "latest_event_at"} for k in rows[0]):
        raise LabError(502, "invalid_aggregate")
    text = str(rows[0].get("event_count", ""))
    if not re.fullmatch(r"[0-9]{1,16}", text) or int(text) > 2**53 - 1:
        raise LabError(502, "invalid_aggregate")
    count = int(text)
    latest_value = rows[0].get("latest_event_at")
    if count == 0 and latest_value in (None, ""):
        return {"source": "final", "total_rows": 1, "event_count": 0, "latest_event_at": None}
    try:
        stamp = Decimal(str(latest_value))
        if not count or not stamp.is_finite() or not spec["earliest"] <= stamp < spec["latest"]:
            raise ValueError
        seconds = int(stamp)
        micros = int((stamp - seconds) * 1_000_000)
    except (InvalidOperation, ValueError, OverflowError) as exc:
        raise LabError(502, "invalid_aggregate") from exc
    latest = datetime.fromtimestamp(seconds, timezone.utc) + timedelta(microseconds=micros)
    return {"source": "final", "total_rows": 1, "event_count": count, "latest_event_at": latest.isoformat().replace("+00:00", "Z")}


class FreshnessService:
    def __init__(self, ledger, native, access, owner):
        self.ledger = ledger
        self.native = native
        self.access = access
        self.owner = owner

    def receipt(self, request_id, status, claim=None, **fields):
        reply = {"schema_version": "1", "principal": self.owner, "request_id": request_id, "status": status, **fields}
        if claim:
            reply["job_ref"] = claim.sid
        return reply

    def start(self, request_id, spec):
        digest = self.access.require(spec["index"])
        claim, created = self.ledger.claim(self.owner, request_id, spec, digest)
        if not created:
            return self.status(request_id)
        if self.ledger.find(self.owner, request_id).cancel_state:
            self.ledger.cancel(self.owner, request_id, confirmed=True)
            return self.receipt(request_id, "cancel_confirmed", claim)
        try:
            sid = self.native.submit(dispatch_fields(spec, claim.sid))
        except Exception:
            return self.receipt(request_id, "dispatch_unconfirmed", claim)
        if sid != claim.sid:
            return self.receipt(request_id, "dispatch_unconfirmed", claim)
        if self.ledger.find(self.owner, request_id).cancel_state:
            return self.cancel(request_id)
        return self.receipt(request_id, "accepted", claim)

    def job(self, claim):
        entry = self.native.job(claim.sid)
        if entry is None:
            return None
        job = entry.get("content", {})
        acl = entry.get("acl") or job.get("eai:acl") or {}
        if acl.get("owner") != self.owner or job.get("sid") != claim.sid:
            raise LabError(409, "native_job_identity_mismatch")
        return job

    def status(self, request_id):
        claim = self.ledger.find(self.owner, request_id)
        if claim is None:
            return self.receipt(request_id, "not_found")
        if claim.cancel_state:
            return self.receipt(request_id, "cancel_" + ("confirmed" if claim.cancel_state == "confirmed" else "unconfirmed"), claim)
        if self.access.require(claim.spec["index"]) != claim.access_digest:
            return self.receipt(request_id, "incomplete", claim, code="access_scope_changed")
        job = self.job(claim)
        if job is None:
            return self.receipt(request_id, "dispatch_unconfirmed", claim)
        if job.get("dispatchState") in PENDING:
            return self.receipt(request_id, "running", claim)
        code = verify_completion(job, claim)
        if code:
            return self.receipt(request_id, "incomplete", claim, code=code)
        try:
            result = aggregate(self.native.results(claim.sid), claim.spec)
        except LabError as exc:
            return self.receipt(request_id, "incomplete", claim, code=exc.code)
        if self.ledger.find(self.owner, request_id).cancel_state:
            return self.receipt(request_id, "cancel_unconfirmed", claim)
        spec = claim.spec
        return self.receipt(request_id, "complete", claim,
            scope={"splunk_principal": self.owner, "job_owner": self.owner, "index": spec["index"], "template": TEMPLATE},
            bounds={"earliest_utc": utc(spec["earliest"]), "latest_utc": utc(spec["latest"]), "mode": "historical",
                    "server_max_runtime_seconds": spec["max_runtime_seconds"], "runtime_limit_source": "job_max_time",
                    "sampled": False, "allow_partial_results": False},
            completion={"dispatch_state": "DONE", "is_done": True, "is_failed": False, "is_finalized": False,
                        "coverage": "complete", "limit_hit": False}, result=result)

    def cancel(self, request_id):
        claim = self.ledger.find(self.owner, request_id)
        if claim is None:
            return self.receipt(request_id, "not_found")
        if claim.cancel_state == "confirmed":
            return self.receipt(request_id, "cancel_confirmed", claim)
        try:
            job = self.job(claim)
        except LabError:
            raise
        except Exception:
            job = None
        if job is not None and job.get("dispatchState") not in PENDING and not claim.cancel_state:
            return self.receipt(request_id, "already_terminal", claim)
        self.ledger.cancel(self.owner, request_id)
        if job is not None:
            try:
                self.native.cancel(claim.sid)
            except Exception:
                return self.receipt(request_id, "cancel_unconfirmed", claim)
            self.ledger.cancel(self.owner, request_id, confirmed=True)
            return self.receipt(request_id, "cancel_confirmed", claim)
        return self.receipt(request_id, "cancel_unconfirmed", claim)
