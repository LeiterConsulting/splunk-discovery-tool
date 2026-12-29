"""Single-check protocol. Secrets, native job IDs and raw definitions stay in Splunk."""
import re
import time

from discovery_evidence_events import event_aggregate, MAX_WINDOW_SECONDS
from discovery_evidence_settings import settings_aggregate
from discovery_lab import LabError

FIELDS = {"schema_version", "request_id", "check_id", "query_sha256", "earliest_epoch", "latest_epoch"}


def _authenticate(native, user, allowed):
    if not user or user == "*" or user not in allowed:
        raise LabError(403, "evidence_disabled")
    context = native.request("/services/authentication/current-context").get("entry", [])
    record = context[0].get("content", {}) if len(context) == 1 else {}
    capabilities = record.get("capabilities")
    if record.get("username") != user or not isinstance(capabilities, list) or "search" not in capabilities:
        raise LabError(403, "identity_unavailable")
    return sorted(record.get("roles", [])), sorted(capabilities)


def run_check(native, user, allowed, args, checks):
    if (set(args) != FIELDS or any(not isinstance(v, str) for v in args.values())
            or args["schema_version"] != "1" or not re.fullmatch("[a-f0-9]{32}", args["request_id"])):
        raise LabError(400, "invalid_request")
    before = _authenticate(native, user, allowed)
    spec = checks.get(args["check_id"])
    if not spec or args["query_sha256"] != spec[1]:
        raise LabError(409, "check_version_mismatch")
    kind, _, query = spec
    bounds = args["earliest_epoch"], args["latest_epoch"]
    if kind == "settings" and bounds == ("0", "0"):
        row, proof = settings_aggregate(native.request, args["check_id"])
    elif kind == "events" and all(re.fullmatch("[1-9][0-9]{0,10}", v) for v in bounds):
        start, end = map(int, bounds)
        if not 0 < end - start <= MAX_WINDOW_SECONDS or end > int(time.time()):
            raise LabError(400, "invalid_bounds")
        row, proof = event_aggregate(native, user, args["request_id"], query, start, end)
    else:
        raise LabError(400, "invalid_bounds")
    if _authenticate(native, user, allowed) != before:
        raise LabError(409, "access_scope_changed")
    return {**args, "principal": user, "kind": kind, "complete": True, "proof": proof, "aggregate": row}
