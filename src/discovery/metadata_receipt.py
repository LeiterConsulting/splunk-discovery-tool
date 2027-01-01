"""Validate Splunk MCP metadata receipts independently of normalized row fields."""

import json


class MetadataResult(dict):
    """Keep local confirmation separate from the gateway's JSON and the search contract."""

    def __init__(self, data, step, confirmation):
        super().__init__(data)
        self.step = step
        self.confirmation = confirmation


def _envelope(body):
    # Accept one structured result, one JSON text result, or matching copies.
    # Unknown envelope fields may describe paging or incomplete coverage.
    if not isinstance(body, dict) or body.keys() - {"id", "jsonrpc", "result"}:
        return None
    result = body.get("result")
    if (not isinstance(result, dict) or result.keys() - {"structuredContent", "content", "isError"}
            or result.get("isError", False) is not False):
        return None
    data = result.get("structuredContent")
    content = result.get("content", [])
    if not isinstance(content, list) or len(content) > 1:
        return None
    if content:
        part = content[0]
        if (not isinstance(part, dict) or part.keys() - {"type", "text"}
                or part.get("type") != "text" or not isinstance(part.get("text"), str)):
            return None
        try:
            mirror = json.loads(part["text"])
            if "structuredContent" in result and json.dumps(mirror, sort_keys=True) != json.dumps(data, sort_keys=True):
                return None
        except (ValueError, RecursionError):
            return None
        data = mirror
    return data if isinstance(data, dict) else None


def _confirmation(step, arguments, body):
    data = _envelope(body)
    if (not data or data.keys() - {"results", "total_rows", "truncated", "complete"}
            or data.get("complete", True) is not True or data.get("truncated", False) is not False):
        return ""
    rows = data.get("results")
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        return ""
    if "total_rows" in data and (type(data["total_rows"]) is not int or data["total_rows"] != len(rows)):
        return ""
    if step == "platform_info":
        if (arguments or len(rows) != 1 or not all(
            isinstance(rows[0].get(key), str) and rows[0][key].strip() for key in ("version", "build")
        )):
            return ""
    else:
        limits = [arguments[k] for k in ("row_limit", "count", "limit", "max_results") if k in arguments]
        if (len(arguments) != 2 or arguments.get("type", arguments.get("object_type")) != "apps"
                or len(limits) != 1 or type(limits[0]) is not int or not len(rows) < limits[0] <= 1000):
            return ""
        names = set()
        for row in rows:
            name = row.get("title", row.get("name"))
            if not isinstance(name, str) or not name or name != name.strip() or len(name) > 256:
                return ""
            # Normalization flattens nested content and prefers title over name.
            # Reject an identity change even if two rows would simply swap names.
            if any(layer[key] != name for layer in (row, row.get("content")) if isinstance(layer, dict)
                   for key in ("title", "name") if key in layer):
                return ""
            names.add(name.casefold())
        if len(names) != len(rows):
            return ""
    if data.get("complete") is True:
        return "complete"
    if "total_rows" in data and data.get("truncated") is False:
        return "total_rows_and_truncated"
    return ""


def metadata_result(tool, requested, arguments, body, parsed):
    """Only two fixed metadata calls can use a counted, untruncated result as proof."""
    if tool in ("splunk_get_info", "get_splunk_info"):
        step = "platform_info"
    elif (tool in ("splunk_get_knowledge_objects", "get_knowledge_objects")
          and requested.get("type") == "apps"):
        step = "installed_apps"
    else:
        return parsed
    return MetadataResult(parsed, step, _confirmation(step, arguments, body))
