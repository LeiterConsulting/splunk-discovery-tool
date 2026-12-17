"""Authenticated read-only Splunk Web endpoint for the operator view."""

import json
import os
import sys
from pathlib import Path

import splunk.rest
from splunk.persistconn.application import PersistentServerConnectionApplication

sys.path.insert(0, str(Path(__file__).resolve().parent))
from discovery_config import APP_ID
from discovery_operator import operator_allowed, operator_snapshot


class OperatorHandler(PersistentServerConnectionApplication):
    def __init__(self, _command_line=None, _command_arg=None):
        super().__init__()

    @staticmethod
    def response(status, payload):
        return {"status": status, "payload": payload, "headers": {"Cache-Control": "no-store"}}

    def handle(self, raw):
        try:
            request = json.loads(raw)
            if request.get("method", "").upper() != "GET":
                return self.response(405, {"code": "method_not_allowed"})
            session = request.get("session") or {}
            user, token = session.get("user"), session.get("authtoken")
            if not user or not token:
                return self.response(403, {"code": "operator_access_required"})

            def fetch(path, **params):
                _, reply = splunk.rest.simpleRequest(
                    path, method="GET", sessionKey=token, getargs={"output_mode": "json", **params},
                    timeout=4, raiseAllErrors=True,
                )
                return json.loads(reply)

            entries = fetch("/services/authentication/current-context").get("entry", [])
            context = entries[0].get("content", {}) if len(entries) == 1 else {}
            if not operator_allowed(context, user):
                return self.response(403, {"code": "operator_access_required"})
            root = Path(os.environ["SPLUNK_HOME"]) / "var" / "lib" / "splunk" / APP_ID
            snapshot = operator_snapshot(fetch, root)
            snapshot["handler_build"] = int(os.environ.get("DISCOVERY_COMPANION_BUILD", "0"))
            return self.response(200, snapshot)
        except Exception:
            return self.response(503, {"code": "operator_status_unavailable"})
