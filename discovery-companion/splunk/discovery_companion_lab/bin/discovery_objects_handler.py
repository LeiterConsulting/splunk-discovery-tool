"""Separate GET-only handler. Enabling freshness never enables object projection."""
import json
import sys
from pathlib import Path

from splunk.persistconn.application import PersistentServerConnectionApplication

sys.path.insert(0, str(Path(__file__).resolve().parent))
from discovery_companion_handler_v04 import NativeJobs, wire_arguments
from discovery_config import configuration
from discovery_lab import LabError
from discovery_objects import dependency_page


class ObjectHandler(PersistentServerConnectionApplication):
    def __init__(self, _command_line=None, _command_arg=None):
        super(PersistentServerConnectionApplication, self).__init__()

    def handle(self, raw):
        try:
            req = json.loads(raw)
            if req.get("method", "").upper() != "GET":
                raise LabError(405, "method_not_allowed")
            args = wire_arguments(req, "GET", {"schema_version", "kind", "offset"})
            session = req.get("session") or {}
            token = session.get("authtoken")
            if not token:
                raise LabError(403, "identity_unavailable")
            users = configuration().get("dependencies", "allowed_users", fallback="")
            allowed = {u.strip() for u in users.split(",") if u.strip() and u.strip() != "*"}
            payload = dependency_page(NativeJobs(token).request, session.get("user"), allowed, args)
            status = 200
        except LabError as exc:
            status, payload = exc.status, {"code": exc.code}
        except (ValueError, TypeError, KeyError, AttributeError):
            status, payload = 400, {"code": "invalid_request"}
        except Exception:
            status, payload = 503, {"code": "inventory_unavailable"}
        return {"status": status, "payload": payload, "headers": {"Cache-Control": "no-store"}}
