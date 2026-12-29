"""Caller-bound completion evidence for an already approved event search."""

import hashlib
import re
import time
from decimal import Decimal

from discovery_freshness import PENDING, epoch
from discovery_lab import LabError

MAX_RUNTIME_SECONDS = 12
MAX_WINDOW_SECONDS = 30 * 86400
MAX_EPOCH = 32503680000
POLL_SECONDS = 0.2
ROW_FIELDS = {"match_count", "earliest_epoch", "latest_epoch", "newest_event_epoch", "observed_at_epoch"}
INCOMPLETE = re.compile(r"\b(?:truncated|truncation|timed?[-_ ]?out|partial|finalized|failed)\b", re.I)


def _remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise LabError(504, "search_timeout")
    return seconds


def _call(deadline, operation, argument, error="completion_unverified"):
    _remaining(deadline)
    try:
        reply = operation(argument)
    except TimeoutError:
        raise LabError(504, "search_timeout") from None
    except LabError:
        raise
    except Exception:
        raise LabError(502, error) from None
    _remaining(deadline)
    return reply


def _flag(value, expected):
    return (type(value) in (bool, int) and value == expected) or value == str(int(expected))


def _check_diagnostics(data, pending=False):
    if not isinstance(data, dict):
        raise LabError(502, "completion_unverified")
    messages = data.get("messages", [] if pending else None)
    if not isinstance(messages, list) or any(data.get(k) for k in ("warnings", "errors", "error", "error_message")):
        raise LabError(502, "completion_unverified")
    for message in messages:
        if (not isinstance(message, dict) or message.get("type") not in ("INFO", "DEBUG")
                or not isinstance(message.get("text", ""), str) or INCOMPLETE.search(message.get("text", ""))):
            raise LabError(502, "completion_unverified")
    for key in ("isFailed", "isFinalized", "isRealTimeSearch", "isZombie", "isError", "isPartial",
                "isTruncated", "isTimedOut", "isPreview", "preview", "partial", "truncated",
                "timed_out", "timedOut", "sampled", "limit_hit", "isSampled", "isResultsTruncated"):
        if key in data and not _flag(data[key], False):
            raise LabError(502, "completion_unverified")


def _finished(entry, principal, fields):
    job = entry.get("content") if isinstance(entry, dict) else None
    if not isinstance(job, dict):
        raise LabError(502, "completion_unverified")
    acls = [source[key] for source, key in ((entry, "acl"), (job, "eai:acl")) if key in source]
    if (job.get("sid") != fields["id"] or not acls
            or any(not isinstance(acl, dict) or acl.get("owner") != principal for acl in acls)):
        raise LabError(409, "native_job_identity_mismatch")
    state = job.get("dispatchState")
    pending = isinstance(state, str) and state in PENDING
    _check_diagnostics(job, pending)
    if pending:
        return False
    if (state != "DONE" or not _flag(job.get("isDone"), True) or not _flag(job.get("isPaused", False), False)
            or any(k not in job for k in ("isFailed", "isFinalized", "isRealTimeSearch"))
            or str(job.get("resultCount")) != "1" or not re.fullmatch(r"1(?:\.0+)?", str(job.get("doneProgress", 1)))):
        raise LabError(502, "completion_unverified")
    request = job.get("request")
    if (job.get("search") != fields["search"] or not isinstance(request, dict)
            or any(str(request.get(k)) != value for k, value in fields.items())):
        raise LabError(502, "bounds_unverified")
    try:
        actual = epoch(job["earliestTime"]), epoch(job["latestTime"])
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
        raise LabError(502, "bounds_unverified") from None
    if actual != (int(fields["earliest_time"]), int(fields["latest_time"])):
        raise LabError(502, "window_mismatch")
    return True


def _stamp(value):
    if type(value) not in (str, int, float) or not re.fullmatch(r"[0-9]{1,11}(?:\.[0-9]{1,9})?", str(value)):
        raise LabError(502, "invalid_aggregate")
    stamp = Decimal(str(value))
    if stamp >= MAX_EPOCH:
        raise LabError(502, "invalid_aggregate")
    return stamp


def _aggregate(payload, sid, earliest, latest):
    _check_diagnostics(payload)
    rows = payload.get("results")
    if (payload.get("preview") is not False or str(payload.get("init_offset", 0)) != "0"
            or payload.get("sid", sid) != sid or payload.get("dispatchState", "DONE") != "DONE"
            or any(not _flag(payload[k], True) for k in ("isDone", "complete") if k in payload)
            or any(str(payload[k]) != "1" for k in ("resultCount", "total_rows") if k in payload)
            or not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict)
            or set(rows[0]) - ROW_FIELDS):
        raise LabError(502, "invalid_aggregate")
    row = rows[0]
    count = row.get("match_count")
    if isinstance(count, str) and re.fullmatch(r"[0-9]{1,16}", count):
        count = int(count)
    if type(count) is not int or not 0 <= count <= 2**53 - 1:
        raise LabError(502, "invalid_aggregate")
    observed = _stamp(row.get("observed_at_epoch"))
    if (_stamp(row.get("earliest_epoch")) != earliest or _stamp(row.get("latest_epoch")) != latest
            or observed < latest):
        raise LabError(502, "window_mismatch")
    newest = row.get("newest_event_epoch")
    if count:
        newest = _stamp(newest)
        # Check before and after conversion to the host's JSON numeric representation.
        if not earliest <= newest < latest or not earliest <= float(newest) < latest:
            raise LabError(502, "invalid_aggregate")
        newest = float(newest)
    elif newest not in (None, ""):
        raise LabError(502, "invalid_aggregate")
    return dict(match_count=count, earliest_epoch=earliest, latest_epoch=latest,
                observed_at_epoch=float(observed), newest_event_epoch=newest if count else None)


def event_aggregate(native, principal, request_id, query, earliest, latest):
    """The caller resolves the pinned template and authorizes its scope before dispatch."""
    if not isinstance(principal, str) or not principal.strip():
        raise LabError(403, "identity_unavailable")
    if not isinstance(request_id, str) or not re.fullmatch(r"[0-9a-f]{32}", request_id):
        raise LabError(400, "invalid_request_id")
    if not isinstance(query, str) or not query.strip() or re.search(r"\b(?:_index_)?(?:earliest|latest)\s*=", query, re.I):
        raise LabError(400, "invalid_template")
    if (type(earliest) is not int or type(latest) is not int or earliest < 1
            or latest >= MAX_EPOCH or not 0 < latest - earliest <= MAX_WINDOW_SECONDS):
        raise LabError(400, "invalid_bounds")
    sid = "discovery_evidence_" + hashlib.sha256(f"v1\0{principal}\0{request_id}".encode()).hexdigest()[:40]
    fields = {
        "id": sid, "search": query, "exec_mode": "normal",
        "earliest_time": str(earliest), "latest_time": str(latest),
        "max_time": str(MAX_RUNTIME_SECONDS), "allow_partial_results": "false",
        "enable_lookups": "false", "sample_ratio": "1",
    }
    deadline = time.monotonic() + MAX_RUNTIME_SECONDS
    if _call(deadline, native.submit, fields.copy(), "dispatch_unconfirmed") != sid:
        raise LabError(502, "dispatch_unconfirmed")
    while not _finished(_call(deadline, native.job, sid), principal, fields):
        time.sleep(min(POLL_SECONDS, _remaining(deadline)))
    row = _aggregate(_call(deadline, native.results, sid), sid, earliest, latest)
    return row, dict(dispatch_state="DONE", result_count=1, preview=False, finalized=False,
                     failed=False, earliest_epoch=earliest, latest_epoch=latest)
