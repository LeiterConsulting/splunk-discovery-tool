"""Check one index from two saved snapshots. Only the server chooses SPL and time bounds."""
import asyncio
import hashlib
import json
from typing import Literal

from cryptography.fernet import InvalidToken
from fastapi import HTTPException
from pydantic import BaseModel, Field

from capabilities.tools.dashboards import INDEX_RE
import chat_search
from chat_agent import classify_tool_result
import spl_cards


class Check(BaseModel, extra="forbid"):
    first: str = Field(pattern=r"^[0-9]{8}_[0-9]{6}$")
    second: str = Field(pattern=r"^[0-9]{8}_[0-9]{6}$")
    index: str = Field(min_length=1, max_length=120)
    context: str = Field(min_length=1, max_length=1024)
    mode: Literal["replay", "current"]


def _digest(pair, binding):
    payload = json.dumps([binding, pair["sources"], pair["rows"]], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).digest()


def seal(pair, binding, cipher):
    return cipher.encrypt(_digest(pair, binding)).decode()


def plan(check, pair, binding, cipher, now):
    """Reconstruct the plan against the original actor, workspace, connection and visible evidence."""
    try:
        if cipher.decrypt(check.context.encode(), ttl=1800) != _digest(pair, binding):
            raise InvalidToken
    except InvalidToken:
        raise HTTPException(409, "Reports or connection changed, or this comparison expired. Reopen Compare reports.") from None
    row = next((item for item in pair["rows"] if item["name"] == check.index), None)
    if not row or not INDEX_RE.fullmatch(check.index):
        raise HTTPException(400, "Choose one named index from the comparison.")
    if check.mode == "current":
        if row.get("points") and row["points"][1] is not None:
            raise HTTPException(409, "The latest selected report measured metric points. Use a metric search.")
        return [dict(side="current", window=[now - 86400, now], expected=None)]
    work = []
    for i, side in ((1, "later"), (0, "earlier")):
        source = pair["sources"][i]
        window = source["window"]
        if row[side] is None or source["untyped"] or not window:
            continue
        start, end = window
        if start <= 0 or end > now or end - start != 86400:
            raise HTTPException(409, "The recorded window cannot be replayed safely.")
        work.append(dict(side=side, window=window, expected=row[side]))
    if not work:
        raise HTTPException(409, "No typed count with an exact window is available. Check the last 24 hours separately.")
    return work


def _count(reply, attempts, args):
    """Accept exactly one complete aggregate and an exact bounded dispatch."""
    if not isinstance(reply, dict) or len(attempts) != 1:
        return None
    step = attempts[0]
    if (step["state"] != "returned" or step["query"] != args["query"]
            or not chat_search.keeps_window(args, step["bounds"])):
        return None
    result = classify_tool_result(reply)
    count = chat_search.event_count(result)
    if (count is None or str(count) != step.get("event_count") or result.get("total_rows") not in (None, 1)
            or result.get("has_diagnostics") or set(result["rows"][0]) != {"event_count"}):
        return None
    return count


async def check_counts(index, work, dispatch, guard):
    """A mismatch or inconclusive response stops the check. Never automatically resubmit."""
    query = f"| tstats count as event_count where index={index}"
    checks = []
    seen = {}
    result = {"index": index, "query": query, "checks": checks, "planned": len(work), "searches": 0}
    for item in work:
        guard()
        interval = tuple(item["window"])
        reused = interval in seen
        if not reused:
            args = {"query": query, "earliest_time": str(interval[0]), "latest_time": str(interval[1]),
                    "row_limit": spl_cards.ROW_LIMIT}
            with chat_search.capture() as calls:
                try:
                    reply = await asyncio.wait_for(dispatch(args), timeout=spl_cards.TIMEOUT)
                except asyncio.TimeoutError:
                    reply = None
            guard()
            result["searches"] += sum(c["state"] != "blocked" for c in calls)
            seen[interval] = _count(reply, calls, args)
        value = seen[interval]
        state = ("unconfirmed" if value is None else "current" if item["side"] == "current"
                 else "matched" if value == item["expected"] else "different")
        checks.append({**item, "state": state, "observed": value, "reused": reused})
        if state != "matched":
            break
    return result
