"""Per-dispatch evidence for the searches shown with one authenticated Chat reply."""

import json
import re
import time
from contextlib import contextmanager
from contextvars import ContextVar
from cryptography.fernet import InvalidToken

from chat_agent import classify_tool_result


_turn = ContextVar("chat_search", default=None)
INDEX_RANKING = "| tstats count where index=* by index | sort - count | head 25"
_TIME = re.compile(
    r"now|[0-9]{1,13}(?:\.[0-9]{1,6})?|"
    r"(?:[+-]?[0-9]{1,8}(?:mon|[smhdwy]))?(?:@(?:mon|[smhdy]|w[0-6]?))?"
)
_LIMITS = ("row_limit", "count", "limit", "max_results")


@contextmanager
def capture():
    """Isolate each turn, retaining dispatch order even if replies arrive out of order."""
    turn = []
    token = _turn.set(turn)
    try:
        yield turn
    finally:
        _turn.reset(token)


def attempt(tool, arguments, *, blocked=False):
    """Called after schema adaptation. Include only recognizable time and limit fields."""
    turn = _turn.get()
    if turn is None:
        return
    query = arguments.get("query")
    if not isinstance(query, str) or not query.strip():
        return
    bounds = {}
    if not blocked:
        for field in ("earliest_time", "latest_time", "earliest", "latest"):
            value = arguments.get(field)
            if type(value) in (str, int) and str(value) and _TIME.fullmatch(str(value)):
                bounds[field] = value
        for field in _LIMITS:
            value = arguments.get(field)
            if type(value) in (int, str) and re.fullmatch(r"[0-9]{1,9}", str(value)):
                bounds[field] = value
    record = dict(query=query.strip(), tool=tool, bounds=bounds, state="blocked" if blocked else "unconfirmed")
    turn.append(record)
    return record


def pin_window(arguments, end):
    """Resolve a bounded inventory duration once, before adapting to the gateway schema."""
    start = arguments.get("earliest_time")
    match = re.fullmatch(r"-(\d{1,8})([mhd])", str(start))
    if not match or arguments.get("latest_time") != "now" or "earliest" in arguments or "latest" in arguments:
        return arguments, None
    seconds = int(match[1]) * {"m": 60, "h": 3600, "d": 86400}[match[2]]
    if not 0 < seconds <= 30 * 86400:
        return arguments, None
    return {**arguments, "earliest_time": str(end - seconds), "latest_time": str(end)}, start


def keeps_window(requested, prepared):
    """An MCP schema can rename either field, but cannot silently widen a search."""
    for name in ("earliest", "latest"):
        value = requested.get(name + "_time", requested.get(name))
        if value is not None and str(prepared.get(name + "_time", prepared.get(name))) != str(value):
            return False
    return True


def event_count(outcome):
    """A measured zero must be a non-negative integer in a single complete aggregate row."""
    rows = outcome.get("rows") or []
    if (outcome.get("status") != "data" or outcome.get("truncated") or len(rows) != 1
            or not isinstance(rows[0], dict) or not outcome.get("has_result_rows")):
        return None
    for key in ("event_count", "count", "COUNT"):
        if key in rows[0]:
            value = rows[0][key]
            if type(value) in (str, int) and re.fullmatch(r"[0-9]{1,20}", str(value)):
                return int(value)
            return None
    return None


def received(body, record=None):
    """A response can prove a cap or a partial sample without proving completion."""
    turn = _turn.get()
    if not turn:
        return
    if record is None:
        record = turn[-1]
    if record["state"] == "blocked":
        return
    outcome = classify_tool_result(body)
    if outcome["status"] == "error" or not outcome.get("has_result_rows"):
        return
    size = outcome["row_count"]
    record["rows"] = size
    if record.get("rolling_start"):
        record["observed_at"] = int(time.time())
    if record["query"] == INDEX_RANKING and size <= 25:
        names = [row.get("index") or row.get("INDEX") for row in outcome["rows"] if isinstance(row, dict)]
        if len(names) == size and all(isinstance(name, str) and 0 < len(name) <= 120 for name in names):
            counts = [row.get("count", row.get("COUNT")) for row in outcome["rows"]]
            record["_ranked"] = {
                name: str(count) if type(count) in (str, int) and re.fullmatch(r"[0-9]{1,20}", str(count)) else None
                for name, count in zip(names, counts)
            }
    if outcome["truncated"]:
        record["state"] = "partial"
    elif any(0 < int(record["bounds"].get(k, 0)) <= size for k in _LIMITS):
        record["state"] = "at_limit"
    elif not size:
        record["state"] = "empty"
    else:
        record["state"] = "returned"
        if re.fullmatch(r"\|\s*tstats\s+count\s+as\s+event_count\s+where\s+index=\S+", record["query"], re.I):
            count = event_count(outcome)
            if count is None:
                record["state"] = "unconfirmed"
            else:
                record["event_count"] = str(count)


def ranking_context(turn, steps, binding, cipher):
    """Seal only the displayed ranking's membership and the actual post-adaptation interval."""
    if len(steps) != 1 or len(turn) != 1 or not binding:
        return None
    step = steps[0]
    if (step["query"] != INDEX_RANKING or step["state"] not in ("returned", "empty", "at_limit")
            or "_ranked" not in turn[0]):
        return None
    bounds = step["bounds"]
    start, end = (str(bounds.get(k + "_time", bounds.get(k))) for k in ("earliest", "latest"))
    if not all(re.fullmatch(r"[1-9][0-9]{0,9}", value) for value in (start, end)):
        return None
    pinned, duration = pin_window({"earliest_time": step.get("rolling_start"), "latest_time": "now"}, int(end))
    if not duration or pinned["earliest_time"] != start:
        return None
    return cipher.encrypt(json.dumps([binding, start, end, list(turn[0]["_ranked"])], ensure_ascii=False).encode()).decode()


def original_ranking(context, binding, cipher):
    try:
        original, start, end, names = json.loads(cipher.decrypt(context.encode()))
    except (InvalidToken, ValueError, TypeError):
        return None
    if binding and original == binding:
        return start, end, names


def for_reply(turn, result):
    """Compatibility field only for the matching final dispatch."""
    if not turn or not isinstance(result, dict) or result.get("report_timestamp"):
        return None
    query = result.get("spl_query")
    if isinstance(query, str) and query.strip() == turn[-1]["query"]:
        return {key: value for key, value in turn[-1].items() if key not in ("query", "_ranked")}
    return None


def steps_for_reply(turn, result, windows):
    """Only expose searches already visible in this reply. Never copy raw MCP arguments or rows."""
    if not turn or not isinstance(result, dict) or result.get("report_timestamp"):
        return []
    visible = [result.get("spl_query")]
    for call in result.get("tool_calls") or []:
        if isinstance(call, dict):
            visible.append(call.get("spl_query"))
            if isinstance(call.get("args"), dict):
                visible.append(call["args"].get("query"))
    queries = {query.strip() for query in visible if isinstance(query, str)}
    steps = []
    for record in turn:
        if record["query"] not in queries:
            continue
        step = {key: value for key, value in record.items() if key != "_ranked"}
        if windows:
            step["requested_windows"] = windows
        steps.append(step)
    return steps
