"""Host-side request and receipt checks for pinned, single-aggregate evidence packs."""

from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import json
import re
import secrets
from typing import Literal

from pydantic import BaseModel, Field, StrictBool, StrictInt, model_validator

from chat_agent import classify_tool_result
from chat_search import pin_window
from mcp_receipt import rows_confirmed


class Validation(BaseModel, extra="forbid"):
    pack_id: str = Field(pattern=r"^[a-z][a-z0-9_]{0,79}$")
    timestamp: str | None = Field(
        default=None, pattern=r"^(latest|previous|[0-9]{8}_[0-9]{6})$"
    )
    earliest: str = Field(default="-14d", pattern=r"^-[1-9][0-9]{0,2}[hd]$")
    latest: Literal["now"] = "now"
    replay_earliest_epoch: StrictInt | None = Field(default=None, ge=1, le=99_999_999_999)
    replay_latest_epoch: StrictInt | None = Field(default=None, ge=1, le=99_999_999_999)
    cadence_minutes: StrictInt | None = Field(default=None, ge=1, le=43_200)
    confirmed: StrictBool = False
    include_ai: StrictBool = False

    @model_validator(mode="after")
    def bounded(self):
        if int(self.earliest[1:-1]) > (30 if self.earliest.endswith("d") else 720):
            raise ValueError("Choose a window of at most 30 days.")
        for field in ("replay_earliest_epoch", "replay_latest_epoch", "cadence_minutes"):
            if field in self.model_fields_set and getattr(self, field) is None:
                raise ValueError(f"Supply an integer for {field} or omit it.")
        if (self.replay_earliest_epoch is None) != (self.replay_latest_epoch is None):
            raise ValueError("An exact recheck needs both the start and end of the window.")
        return self


class CheckFailure(Exception):
    def __init__(self, message: str, code: int = 502):
        super().__init__(message)
        self.code = code


def native_review(pack, summary, window):
    """Build a separate Splunk Web search, never dispatched by the MCP runner.

    The random tag prevents accidentally comparing a row copied from a different
    run. It is not authentication. A reviewer must still check the caller, scope
    and completion of the native search. Only numeric aggregates cross back.
    """
    native = pack.get("verification")
    if not native or not summary.get("complete") or not summary.get("sample_rows"):
        return None
    fields = ["match_count"]
    if pack["kind"] == "events":
        if not window["verified"]:
            return None
        fields.extend(["earliest_epoch", "latest_epoch", "newest_event_epoch"])
    else:
        # Native REST on its own cannot attest to the last page at the cap.
        if summary["sample_rows"][0]["inspected_count"] >= pack["input_limit"]:
            return None
        fields.extend(["inspected_count", "checked_count"])
        if "range" in pack:
            fields.extend([pack["range"]["min"], pack["range"]["max"]])
    columns = native.get("columns", [])
    timestamps = {"newest_event_epoch", "observed_at_epoch"}
    timestamps.update(c["field"] for c in columns if c["type"] == "time")
    extras = ["observed_at_epoch", *(c["field"] for c in columns)]
    tag = secrets.token_hex(10)
    values = [f'"{tag}"']
    for key in fields + extras:
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", key):
            return None
        value = f'printf("%.6f",{key})' if key in timestamps else f"tostring({key})"
        values.append(f'if(isnull({key}),"-",{value})')
    expression = ' . "/" . '.join(values)
    return {
        "tag": tag, "fields": fields, "extras": extras,
        "query": native["query"] + " | eval review_code=" + expression,
    }


def plan(pack, selection, end):
    """One absolute window for dispatch, display and comparison. Settings describe the present."""
    args = {"query": pack["query"]}
    window = dict(
        kind=pack["kind"],
        requested_at=datetime.fromtimestamp(end, timezone.utc).isoformat(),
        verified=False,
        earliest=None,
        latest=None,
        earliest_epoch=None,
        latest_epoch=None,
        returned_earliest_epoch=None,
        returned_latest_epoch=None,
    )
    if re.search(r"(?i)\b(?:_index_)?(?:earliest|latest)\s*=", args["query"]):
        raise CheckFailure(
            "This check contains a conflicting inline time range. No search ran.", 409
        )
    if pack["kind"] == "events":
        # Keep the original duration selector for review. Only the pinned epochs
        # drive dispatch, even when this request is made much later.
        replayed = selection.replay_latest_epoch is not None
        anchor = selection.replay_latest_epoch if replayed else end
        args, original = pin_window(
            dict(args, earliest_time=selection.earliest, latest_time=selection.latest),
            anchor,
        )
        if original is None:
            raise CheckFailure(
                "The selected window could not be fixed. No search ran.", 422
            )
        start = int(args["earliest_time"])
        if replayed and (anchor > end or start != selection.replay_earliest_epoch):
            raise CheckFailure(
                "Choose a past window matching the selected duration. No search ran.", 422
            )
        window.update(
            replayed=replayed,
            earliest=original,
            latest=selection.latest,
            earliest_epoch=start,
            latest_epoch=anchor,
        )
    elif pack["kind"] != "settings":
        raise CheckFailure("This check type is unavailable.", 409)
    elif selection.replay_latest_epoch is not None or selection.cadence_minutes is not None:
        raise CheckFailure(
            "Exact windows and expected cadence apply only to event checks. No search ran.", 422
        )
    return {
        "method": "tools/call",
        "params": {"name": "splunk_run_query", "arguments": args},
    }, window


def _epoch(value):
    if type(value) not in (int, str, float) or not re.fullmatch(
        r"[0-9]{1,12}(?:\.0+)?", str(value)
    ):
        return None
    try:
        return int(Decimal(str(value)))
    except InvalidOperation:
        return None


def _payload(result):
    """Use the same response shape as classify_tool_result, including legacy text wrappers."""
    if isinstance(result.get("structuredContent"), dict):
        return result["structuredContent"]
    if "results" in result:
        return result
    for item in result.get("content") or []:
        if isinstance(item, dict) and isinstance(item.get("text"), str):
            try:
                value = json.loads(item["text"])
                return value if isinstance(value, dict) else {}
            except ValueError:
                break
    return {}


def read_receipt(reply, window):
    """Return rows and a conservative completeness verdict. Never turn tool errors into absence."""
    result = reply.get("result") if isinstance(reply, dict) else None
    if isinstance(result, dict) and "content" in result:
        blocks = result["content"]
        if not isinstance(blocks, list) or len(blocks) > 1:
            raise CheckFailure(
                "The gateway returned ambiguous content. Coverage is unknown."
            )
    outcome = classify_tool_result(reply)
    if outcome["status"] == "error":
        code = outcome.get("status_code")
        if code in (401, 403):
            raise CheckFailure(
                "Splunk denied the check. Verify this connection's permissions.", 403
            )
        if code in (408, 504):
            raise CheckFailure("Splunk timed out. Narrow the window and retry.", 504)
        if isinstance(reply, dict) and reply.get("blocked"):
            raise CheckFailure(
                "The gateway cannot safely run the approved check with these bounds.",
                409,
            )
        raise CheckFailure(
            "The MCP tool failed. Coverage is unknown. Check the connection and retry."
        )
    result = reply["result"]
    payload = _payload(result)
    layers = (reply, result, payload)
    for layer in layers:
        if (
            layer.get("error")
            or layer.get("isError")
            or layer.get("error_message")
            or str(layer.get("status_code", 200)) != "200"
            or str(layer.get("status", "")).lower()
            in ("error", "failed", "denied", "timeout")
        ):
            raise CheckFailure("Splunk reported a failed check. Coverage is unknown.")
    rows = outcome["rows"]
    if (
        not outcome.get("has_result_rows")
        or len(rows) > 1
        or any(not isinstance(r, dict) for r in rows)
    ):
        raise CheckFailure(
            "Splunk did not return the expected aggregate. Coverage is unknown."
        )

    # Transport success alone says nothing about partial search peers or a shortened time range.
    proven = any(
        layer.get("complete") is True for layer in (payload, result)
    ) and rows_confirmed(rows, *layers)
    if window["kind"] == "events":
        row = rows[0] if rows else {}
        for key in ("earliest_epoch", "latest_epoch"):
            window["returned_" + key] = _epoch(row.get(key))
        window["verified"] = all(
            window["returned_" + key] == window[key]
            for key in ("earliest_epoch", "latest_epoch")
        )
        proven = proven and window["verified"]
    return rows, bool(proven), outcome["status_code"]
