"""Splunk REST driver for five caller-bound Index Freshness operations."""

import json
import os
import sqlite3
import sys
from pathlib import Path
from urllib.parse import parse_qsl

import splunk.rest
from splunk.persistconn.application import PersistentServerConnectionApplication

# splunkd loads persistent handlers by filename, outside the app's import path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from discovery_access import IndexAccess
from discovery_config import CONTRACT_VERSION, app_info, settings
from discovery_freshness import MAX_WINDOW_SECONDS, TEMPLATE, FreshnessService, request_spec
from discovery_lab import LabError, Ledger, SERVER_SECONDS
from discovery_submit import cancel_once, submit_once, transport_state


class NativeJobs:
    def __init__(self, token):
        self.token = token

    def request(self, path, **params):
        _, raw = splunk.rest.simpleRequest(
            path, method="GET", sessionKey=self.token, getargs={"output_mode": "json", **params},
            raiseAllErrors=True, timeout=12,
        )
        return json.loads(raw)

    def submit(self, fields):
        return submit_once(self.token, fields)

    def job(self, sid):
        try:
            reply = self.request(f"/services/search/jobs/{sid}")
        except Exception as exc:
            if str(getattr(exc, "statusCode", "")) == "404":
                return None
            raise
        entries = reply.get("entry", [])
        return entries[0] if len(entries) == 1 else None

    def results(self, sid):
        return self.request(f"/services/search/v2/jobs/{sid}/results", count="2")

    def cancel(self, sid):
        cancel_once(self.token, sid)


def unique_arguments(pairs):
    arguments = dict(pairs)
    if len(arguments) != len(pairs):
        raise ValueError("Duplicate arguments")
    return arguments


def wire_arguments(request, method, fields):
    if method == "POST":
        payload = request.get("payload", "")
        if not isinstance(payload, str) or len(payload) > 2048:
            raise ValueError("Invalid payload")
        if payload.lstrip().startswith("{"):
            arguments = json.loads(payload, object_pairs_hook=unique_arguments)
        else:
            arguments = unique_arguments(parse_qsl(payload, strict_parsing=True, max_num_fields=len(fields)))
    else:
        arguments = unique_arguments(request.get("query", []))
        if arguments.pop("output_mode", "json") != "json":
            raise ValueError("Invalid output mode")
    if not isinstance(arguments, dict) or set(arguments) != fields:
        raise ValueError("Invalid argument set")
    if arguments.get("schema_version", "1") != "1":
        raise ValueError("Unsupported schema version")
    return arguments


class CompanionHandler(PersistentServerConnectionApplication):
    def __init__(self, _command_line=None, _command_arg=None):
        super(PersistentServerConnectionApplication, self).__init__()
        self.operation = os.environ.get("DISCOVERY_COMPANION_LAB_OPERATION")

    @staticmethod
    def response(status, payload):
        return {"status": status, "payload": payload, "headers": {"Cache-Control": "no-store"}}

    def handle(self, raw):
        try:
            request = json.loads(raw)
            method, fields = {
                "capabilities": ("GET", set()), "indexes": ("GET", {"schema_version"}),
                "start": ("POST", {"schema_version", "request_id", "index", "earliest_utc", "latest_utc", "max_runtime_seconds"}),
                "status": ("GET", {"schema_version", "request_id"}), "cancel": ("POST", {"schema_version", "request_id"}),
            }[self.operation]
            if request.get("method", "").upper() != method:
                raise LabError(405, "method_not_allowed")
            args = wire_arguments(request, method, fields)
            mode, users, indexes = settings()
            session = request.get("session") or {}
            owner, token = session.get("user"), session.get("authtoken")
            if not isinstance(owner, str) or not owner or not token:
                raise LabError(403, "identity_unavailable")
            native = NativeJobs(token)
            entries = native.request("/services/authentication/current-context").get("entry", [])
            context = entries[0].get("content", {}) if len(entries) == 1 else {}
            if context.get("username") != owner or "search" not in context.get("capabilities", []):
                raise LabError(403, "identity_unavailable")
            if self.operation == "capabilities":
                return self.response(200, {"schema_version": "1", "app_version": app_info()["version"], "principal": owner,
                    "handler_build": int(os.environ.get("DISCOVERY_COMPANION_BUILD", "0")),
                    "native_tls": transport_state(), "supported_contracts": [CONTRACT_VERSION], "index_freshness": {"mode": mode if owner in users else "off",
                    "template": TEMPLATE, "max_runtime_seconds": SERVER_SECONDS, "max_window_seconds": MAX_WINDOW_SECONDS}})
            if owner not in users:
                raise LabError(403, "permission_denied")
            access = IndexAccess(native, context.get("roles"), indexes)
            if self.operation == "indexes":
                if mode == "off":
                    raise LabError(403, "pilot_disabled")
                eligible, _ = access.resolve(indexes)
                return self.response(200, {"schema_version": "1", "principal": owner, "indexes": eligible})
            root = Path(os.environ["SPLUNK_HOME"]) / "var" / "lib" / "splunk" / "discovery_companion_lab"
            service = FreshnessService(Ledger(root), native, access, owner)
            request_id = args["request_id"]
            if self.operation == "start":
                if mode != "enabled":
                    raise LabError(403, "pilot_disabled")
                if transport_state() != "verified":
                    raise LabError(503, "native_tls")
                result = service.start(request_id, request_spec(args))
            elif self.operation == "status":
                result = service.status(request_id)
            else:
                result = service.cancel(request_id)
            return self.response(200, result)
        except LabError as exc:
            return self.response(exc.status, {"code": exc.code})
        except (ValueError, TypeError, AttributeError, KeyError):
            return self.response(400, {"code": "invalid_request"})
        except (OSError, sqlite3.Error):
            return self.response(503, {"code": "state_unavailable"})
        except Exception:
            return self.response(503, {"code": "splunk_unavailable"})
