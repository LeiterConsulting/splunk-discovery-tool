"""Caller-only metadata projection. Fixed GET paths, no search dispatch or arbitrary REST."""
import hashlib
import json
import math
import re

from discovery_dependencies import MAX_ROWS, MAX_VIEW, PAGE_SIZE, project_detail
from discovery_lab import LabError

PATHS = {"views": "data/ui/views", "view_details": "data/ui/views", "view_bindings": "data/ui/views",
         "saved_searches": "saved/searches",
         "saved_search_details": "saved/searches", "macros": "admin/macros", "data_models": "datamodel/model",
         "lookup_files": "data/lookup-table-files", "indexes": "data/indexes"}


def _key(app, name, owner):
    return hashlib.sha256(json.dumps([app, name, owner]).encode()).hexdigest()


def _bindings(request, user):
    """Resolve static names in the caller's view app. Never trust a cross-app title match."""
    cache = {}

    def collection(app):
        # No namespace or path supplied by dashboard markup or tool arguments.
        if any(not re.fullmatch(r"[A-Za-z0-9_@][A-Za-z0-9_@.-]{0,159}", value)
               for value in (user, app)) or user == "nobody":
            return None
        page = request(f"/servicesNS/{user}/{app}/saved/searches", count=str(MAX_ROWS), offset="0",
                       sort_key="name", sort_dir="asc", f="disabled")
        rows, paging = page["entry"], page["paging"]
        if (page.get("messages") or paging["offset"] != 0 or type(paging["total"]) is not int
                or len(rows) != paging["total"] or len(rows) > MAX_ROWS):
            return None
        result = {}
        for row in rows:
            acl, target = row["acl"], row["name"]
            origin, owner = acl["app"], acl["owner"]
            if not all(isinstance(v, str) and v.strip() for v in (origin, owner, target)):
                return None
            if target in result:
                result[target] = "ambiguous"
            elif origin != app and acl.get("sharing") != "global":
                result[target] = "unverified"
            else:
                result[target] = _key(origin, target, owner)
        return result

    def resolve(app, refs):
        names = [name for kind, name in refs if kind == "saved_searches"]
        if names and app not in cache and len(cache) < 4:
            try:
                cache[app] = collection(app)
            except Exception:
                cache[app] = None
        rows = cache.get(app)
        return {name: rows.get(name, "not_visible") if rows is not None else "unverified" for name in names}
    return resolve


def _panels(request):
    # At most one additional fixed, bounded GET per page. An incomplete
    # collection cannot prove that a panel name is unique in its app.
    cache = None

    def resolve(app, name, declared):
        nonlocal cache
        if not name or declared not in (None, app):
            return None
        if cache is None:
            cache = {}
            try:
                page = request("/servicesNS/-/-/data/ui/panels", count=str(PAGE_SIZE), offset="0",
                               sort_key="name", sort_dir="asc")
                rows, paging = page["entry"], page["paging"]
                if (page.get("messages") or paging["offset"] != 0 or type(paging["total"]) is not int
                        or len(rows) != paging["total"] or len(rows) > PAGE_SIZE):
                    return None
                for row in rows:
                    key = row["acl"]["app"], row["name"]
                    xml = row["content"].get("eai:data")
                    usable = isinstance(xml, str) and len(xml) <= MAX_VIEW and key not in cache
                    cache[key] = xml if usable else None
            except Exception:
                # Include no partial inventory or native error text.
                cache.clear()
        return cache.get((app, name))
    return resolve


def _flag(value):
    return {"1": True, "true": True, "0": False, "false": False}.get(str(value).lower())


def _alert_flags(data):
    # Project only settings, never action payloads, conditions or thresholds.
    # A zero threshold is configured. Missing fields cannot prove absence.
    tracked = _flag(data.get("alert.track"))
    scheduled = _flag(data.get("is_scheduled"))
    kind = data.get("alert_type")
    threshold = data.get("alert_threshold")
    if (None in (tracked, scheduled) or not isinstance(kind, str) or not kind.strip()
            or not (isinstance(threshold, str) or type(threshold) is int
                    or (type(threshold) is float and math.isfinite(threshold)))):
        raise LabError(503, "incomplete_inventory")
    return {"tracked": tracked, "condition": kind.strip().lower() != "always",
            "threshold": bool(str(threshold).strip()), "scheduled": scheduled}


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
    # /data/indexes defaults to event indexes. Use the global collection and
    # explicitly ask for all types, preserving unknown types as unknown.
    prefix = "/services/" if kind == "indexes" else "/servicesNS/-/-/"
    options = {"datatype": "all"} if kind == "indexes" else {}
    page = request(prefix + PATHS[kind], count=str(PAGE_SIZE), offset=str(offset),
                   sort_key="name", sort_dir="asc", **options)
    entries, paging = page["entry"], page["paging"]
    total = paging["total"]
    if (type(total) is not int or total < 0 or paging.get("offset") != offset or page.get("messages")
            or offset > total or len(entries) != min(PAGE_SIZE, total - offset)):
        raise LabError(503, "incomplete_inventory")
    results = []
    panels = _panels(request)
    resolve = _bindings(request, user)
    for entry in entries:
        name, data = entry["name"], entry["content"]
        if not isinstance(name, str) or not name.strip() or len(name) > 200:
            raise LabError(503, "incomplete_inventory")
        disabled = _flag(data.get("disabled"))
        if kind == "indexes":
            datatype = data.get("datatype")
            if datatype not in ("event", "metric"):
                datatype = "unknown"
            count = data.get("totalEventCount") if datatype == "event" else None
            if disabled is None or (count is not None and (type(count) is not int or count < 0)):
                raise LabError(503, "incomplete_inventory")
            results.append({"name": name, "datatype": datatype, "disabled": disabled, "totalEventCount": count})
            continue
        acl = entry["acl"]
        app = acl["app"]
        if not isinstance(app, str) or not app.strip() or len(app) > 160:
            raise LabError(503, "incomplete_inventory")
        # Different private objects can share both app and name. Keep them distinct
        # for pagination without returning owners, internal URIs or definitions.
        if not isinstance(acl.get("owner"), str) or not acl["owner"].strip():
            raise LabError(503, "incomplete_inventory")
        key = _key(app, name, acl["owner"])
        if kind == "lookup_files":
            results.append({"key": key, "app": app, "name": name})
            continue
        extra = {}
        if kind == "saved_search_details":
            if disabled is None:
                raise LabError(503, "incomplete_inventory")
            state, refs, _ = project_detail("saved_searches", data)
            extra["alert_flags"] = _alert_flags(data)
        elif kind in ("view_details", "view_bindings"):
            state, refs, reason = project_detail("views", data, lambda name, declared: panels(app, name, declared))
            extra["reason"] = reason
            if kind == "view_bindings":
                extra["bindings"] = resolve(app, refs)
        else:
            state, refs, _ = project_detail(kind, data)
        results.append({"key": key, "app": app, "name": name, "state": state, "refs": refs,
                        "disabled": disabled, **extra})
    return {"schema_version": "1", "principal": user, "kind": kind, "offset": offset, "total": total, "results": results}
