"""Explicitly enabled caller-only evidence endpoint. No service account or submitted SPL."""
import json
import sys
import time
from pathlib import Path

import splunk.rest
from splunk.persistconn.application import PersistentServerConnectionApplication

sys.path.insert(0, str(Path(__file__).resolve().parent))
from discovery_companion_handler_v04 import NativeJobs, wire_arguments
from discovery_config import configuration
from discovery_evidence import FIELDS, run_check
from discovery_evidence_catalog import CHECKS
from discovery_freshness import diagnostics_ok
from discovery_lab import LabError


class EvidenceJobs(NativeJobs):
    def __init__(self, token):
        super().__init__(token)
        self.deadline = time.monotonic() + 18

    def request(self, path, **params):
        remaining = self.deadline - time.monotonic()
        if remaining < 1:
            raise LabError(504, "search_timeout")
        _, raw = splunk.rest.simpleRequest(
            path, method="GET", sessionKey=self.token, getargs={"output_mode": "json", **params},
            raiseAllErrors=True, timeout=min(12, int(remaining)),
        )
        payload = json.loads(raw)
        if not diagnostics_ok(payload.get("messages", [])):
            raise LabError(502, "completion_unverified")
        return payload


class EvidenceHandler(PersistentServerConnectionApplication):
    def __init__(self, _command_line=None, _command_arg=None):
        super(PersistentServerConnectionApplication, self).__init__()

    def handle(self, raw):
        try:
            req = json.loads(raw)
            if req.get("method", "").upper() != "POST":
                raise LabError(405, "method_not_allowed")
            args = wire_arguments(req, "POST", FIELDS)
            session = req.get("session") or {}
            token = session.get("authtoken")
            if not token:
                raise LabError(403, "identity_unavailable")
            users = configuration().get("evidence", "allowed_users", fallback="")
            allowed = {u.strip() for u in users.split(",") if u.strip() and u.strip() != "*"}
            payload = run_check(EvidenceJobs(token), session.get("user"), allowed, args, CHECKS)
            status = 200
        except LabError as exc:
            status, payload = exc.status, {"code": exc.code}
        except (ValueError, TypeError, KeyError, AttributeError):
            status, payload = 400, {"code": "invalid_request"}
        except Exception:
            status, payload = 503, {"code": "evidence_unavailable"}
        return {"status": status, "payload": payload, "headers": {"Cache-Control": "no-store"}}
