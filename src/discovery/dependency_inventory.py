"""Shared identity checks for comparisons and single-report dependency paths."""
import re

from discovery_dependencies import MAX_ROWS
from workbench.environment import MAX_OBJECTS

from . import alerts
from .briefing_apps import _obj, _text
from .companion_objects import _digest, application_name

GRAPH = "object_dependencies"
ID = re.compile("[a-f0-9]{64}")


def inventory(graph, kind):
    """A standard listing and a Companion receipt count different populations."""
    source = _obj(_obj(graph.get("sources")).get(kind))
    scope = source.get("identity_scope")
    objects = graph.get("objects")
    if (graph.get("limited") is not False or not isinstance(objects, list) or len(objects) > MAX_OBJECTS
            or source.get("status") != "ok" or source.get("truncated", False) is not False
            or source.get("partial", False) is not False or source.get("rows_confirmed", True) is not True
            or not ID.fullmatch(_text(scope) or "") or type(source.get("verified")) is not int):
        return None
    rows = {}
    for pos, obj in enumerate(objects):
        if not isinstance(obj, dict) or not _text(obj.get("kind")):
            return None
        if obj["kind"] != kind:
            continue
        key = _text(obj.get("object_id"))
        if (not key or not ID.fullmatch(key) or key in rows or not _text(obj.get("name"), 200)
                or application_name(obj) in (None, "(unassigned)")):
            return None
        rows[key] = (obj, f"{GRAPH}.objects[{pos}]")
    if len(rows) == source["verified"] <= MAX_ROWS:
        return scope, rows
    return None


def valid_alerts(graph, catalog, searches):
    if not catalog or not searches or catalog[0] != searches[0] or alerts.summary(graph) is None:
        return False
    parents = {_digest([catalog[0], "alerts", key]): obj for key, (obj, _) in searches[1].items()}
    for key, (obj, _) in catalog[1].items():
        parent = parents.get(key)
        if not parent or any(obj.get(k) != parent.get(k) for k in ("name", "app", "disabled")):
            return False
    return True
