"""Caller-only metadata projection. Fixed GET paths, no search dispatch or arbitrary REST."""
import hashlib
import json
import re

from discovery_dependencies import MAX_ROWS, PAGE_SIZE, project
from discovery_lab import LabError

PATHS = {"views": "data/ui/views", "macros": "admin/macros", "data_models": "datamodel/model"}


def dependency_page(request, user, allowed, args):
    if not user or user not in allowed:
        raise LabError(403, "dependencies_disabled")
    kind = args["kind"]
    if kind not in PATHS or not re.fullmatch(r"0|[1-9][0-9]{0,2}", args["offset"]):
        raise LabError(400, "invalid_request")
    offset = int(args["offset"])
    if offset >= MAX_ROWS or offset % PAGE_SIZE:
        raise LabError(400, "invalid_request")
    context = request("/services/authentication/current-context").get("entry", [])
    identity = context[0].get("content", {}) if len(context) == 1 else {}
    if identity.get("username") != user or "search" not in identity.get("capabilities", []):
        raise LabError(403, "identity_unavailable")
    page = request("/servicesNS/-/-/" + PATHS[kind], count=str(PAGE_SIZE), offset=str(offset),
                   sort_key="name", sort_dir="asc")
    entries, paging = page["entry"], page["paging"]
    total = paging["total"]
    if (type(total) is not int or total < 0 or paging.get("offset") != offset or page.get("messages")
            or offset > total or len(entries) != min(PAGE_SIZE, total - offset)):
        raise LabError(503, "incomplete_inventory")
    results = []
    for entry in entries:
        acl = entry["acl"]
        app, name = acl["app"], entry["name"]
        if not isinstance(app, str) or not app.strip() or len(app) > 160 or not isinstance(name, str) or not name.strip() or len(name) > 200:
            raise LabError(503, "incomplete_inventory")
        data = entry["content"]
        state, refs = project(kind, data)
        # Different private objects can share both app and name. Keep them distinct
        # for pagination without returning owners, internal URIs or definitions.
        key = hashlib.sha256(json.dumps([app, name, acl["owner"]]).encode()).hexdigest()
        disabled = {"1": True, "true": True, "0": False, "false": False}.get(str(data.get("disabled")).lower())
        results.append({"key": key, "app": app, "name": name, "state": state, "refs": refs, "disabled": disabled})
    return {"schema_version": "1", "principal": user, "kind": kind, "offset": offset, "total": total, "results": results}
