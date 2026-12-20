"""One bounded, read-only SPL card run. No model, saved artifacts or result cache."""
import math
import re
import time
from typing import Optional

from fastapi import HTTPException
from pydantic import BaseModel, Field

from chat_agent import classify_tool_result
from incognito.masker import RAW_EVENT_FIELDS
from incognito.patterns import SECRET_PATTERNS
from spl.spl_utils import assess_spl_safety
from spl_card_policy import BUCKET_SIZES, TRANSFORMS, UNRESOLVED


ROW_LIMIT = 500
TIMEOUT = 45
MAX_COLUMNS = 40
MAX_CELL = 512
MAX_CHARACTERS = 450_000
BUCKET_SEARCH = re.compile(BUCKET_SIZES, re.I | re.ASCII)
SENSITIVE = re.compile(r"password|passwd|authorization|cookie|credential|secret|token|(?:api|access|private|session)[_-]?key", re.I)
TIME_TERM = re.compile(r"\b(?:_index_)?(?:earliest|latest|starttime|endtime)(?:u|day|month|year)?\s*=", re.I)
INLINE_WINDOW = re.compile(
    r"(?<!\S)earliest\s*=\s*(0|-[1-9]\d{0,4}[smhdw]|[1-9]\d{0,9})"
    r"(?:\s+latest\s*=\s*(now|[1-9]\d{0,9}))?(?=\s|$)", re.I,
)


class CardSearch(BaseModel, extra="forbid"):
    query: str = Field(min_length=1, max_length=8192, strict=True)
    earliest: str = Field(min_length=1, max_length=12, strict=True)
    latest: str = Field(min_length=1, max_length=12, strict=True)
    app: Optional[str] = Field(default=None, pattern=r"^[\w.-]{1,120}$", strict=True)


def _secret(text):
    return any(pattern.search(text) for pattern in SECRET_PATTERNS)


def _lift_window(query, card):
    """Move a simple base-search interval to MCP. All time needs a bounded picker choice."""
    terms = TIME_TERM.findall(query)
    if not terms:
        return query
    base, sep, rest = query.partition("|")
    match = INLINE_WINDOW.search(base)
    if (not match or len(terms) != (2 if match[2] else 1)
            or any(c in base[:match.start()] for c in "\"'\\")):
        raise HTTPException(400, "Use one time range in the base search or remove it and choose a window on the card.")
    start, end = match[1].lower(), (match[2] or "now").lower()
    if start == "0" and end == "now":
        if card.latest != "now" or not card.earliest.startswith("-"):
            raise HTTPException(400, "This SPL requests all time. Choose a rolling window of up to 30 days.")
    elif (start, end) != (card.earliest, card.latest):
        raise HTTPException(400, "The selected window differs from the time in the SPL. Match the range or remove it.")
    base = (base[:match.start()].rstrip() + " " + base[match.end():].lstrip()).strip()
    return base + (" |" + rest if sep else "")


def prepare(card, now):
    """Validate the selected interval before lifting any inline time modifier."""
    start, end = card.earliest, card.latest
    rolling = re.fullmatch(r"-([1-9]\d{0,4})([smhdw])", start)
    if rolling and end == "now":
        seconds = int(rolling[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[rolling[2]]
        start, end = str(now - seconds), str(now)
    if not (re.fullmatch(r"[1-9]\d{0,9}", start) and re.fullmatch(r"[1-9]\d{0,9}", end)
            and int(end) <= now and 0 < int(end) - int(start) <= 30 * 86400):
        raise HTTPException(400, "Choose a past window of up to 30 days. No search ran.")

    query = card.query.strip()
    if not query or _secret(query) or not assess_spl_safety(query)["allowed"]:
        raise HTTPException(400, "Run now requires a read-only search without credentials.")
    if re.search(UNRESOLVED, query, re.I):
        raise HTTPException(400, "Use a resolved search without placeholders, macros or subsearches.")
    query = _lift_window(query, card)

    # Do not expand a template, inject index=* or submit a custom command.
    _validate_source(query)
    args = {"query": query, "earliest_time": start, "latest_time": end, "row_limit": ROW_LIMIT}
    if card.app:
        args["app"] = card.app
    return args


def _validate_source(query):
    if not assess_spl_safety(query)["allowed"]:
        raise HTTPException(400, "This search cannot run from an SPL card.")
    if re.match(r"\|\s*dbinspect\b", query, re.I):
        if not BUCKET_SEARCH.fullmatch(query):
            raise HTTPException(400, "Use dbinspect with one index selector and stats sum(sizeOnDiskMB) by index.")
        return
    first, *pipeline = query.lstrip().split("|")
    if not first and pipeline and re.match(r"\s*tstats\s", pipeline[0], re.I):
        first = pipeline.pop(0)
    elif not re.match(r"^(?:search\s+)?index\s*=", first, re.I):
        raise HTTPException(400, "Run now supports scoped event searches, tstats and bucket size summaries.")
    if not re.search(r'(?:^|\s)index\s*=\s*(?:"[\w.*-]+"|[\w.*-]+)(?=\s|$)', first, re.I):
        raise HTTPException(400, "Select a valid event index before running this search.")
    if any(not part.strip() or part.split()[0].lower() not in TRANSFORMS for part in pipeline):
        raise HTTPException(400, "This pipeline includes a command outside Run now’s read-only set. Review it in Splunk.")


def result_data(body, receipt, *, bucket_search=None):
    """Limit the in-memory view independently of the gateway and preserve coverage."""
    outcome = classify_tool_result(body)
    if outcome["status"] == "error" or not outcome.get("has_result_rows") or not receipt:
        code = outcome.get("status_code")
        if code in (401, 403):
            raise HTTPException(403, "Splunk denied this search. Check access on the active connection.")
        if code == 504:
            raise HTTPException(504, "Splunk did not respond in time. Try a shorter window.")
        raise HTTPException(502, "No verified rows came back. Check the SPL and this connection.")
    source = outcome["rows"]
    rows, columns = [], {}
    remaining = MAX_CHARACTERS
    omitted = False
    limited = len(source) >= ROW_LIMIT
    if bucket_search:
        measure = bucket_search[3] or re.sub(r"\s+", "", bucket_search[2])
    for row in source[:ROW_LIMIT]:
        if not isinstance(row, dict):
            raise HTTPException(502, "This connection returned an unsupported row format.")
        if bucket_search:
            # Even an unexpected gateway response must not surface raw bucket metadata.
            total = next((k for k in row if isinstance(k, str) and k.lower() == measure.lower()), None)
            if total is None or "index" not in row:
                raise HTTPException(502, "Splunk did not return bucket sizes grouped by index.")
            omitted |= len(row) != 2
            row = {"index": row["index"], total: row[total]}
        item = {}
        for field, value in row.items():
            if (not isinstance(field, str) or not field or len(field) > 128 or field.startswith("__")
                    or field.lower() in RAW_EVENT_FIELDS or SENSITIVE.search(field) or _secret(field)
                    or field in ("constructor", "prototype") or (field not in columns and len(columns) >= MAX_COLUMNS)):
                omitted = True
                continue
            if isinstance(value, (dict, list)) or isinstance(value, float) and not math.isfinite(value):
                omitted = True
                continue
            if isinstance(value, str) and (_secret(value) or len(value) > MAX_CELL):
                value = "[withheld]"
                omitted = True
            if isinstance(value, int) and abs(value) > 2**53 - 1:
                value = str(value)
            remaining -= len(field) + len(str(value))
            item[field] = value
        if remaining < 0:
            limited = True
            break
        if not item:
            raise HTTPException(422, "No displayable fields. Aggregate your events with stats or timechart.")
        rows.append(item)
        columns.update(dict.fromkeys(item))
    return {
        "rows": rows, "columns": list(columns), "received": len(source), "limit": ROW_LIMIT,
        "partial": bool(outcome["truncated"]), "limited": limited, "omitted": omitted,
        "tool": receipt["tool"], "observed": int(time.time()),
    }


def inventory_data(body, tool):
    """Rank the inventory rows actually visible to this caller, retaining only names and MB."""
    outcome = classify_tool_result(body)
    if outcome["status"] == "error" or not outcome.get("has_result_rows"):
        raise HTTPException(502, "The inventory did not return usable index sizes. Check access to index metadata.")
    source = outcome["rows"]
    rows = []
    names = set()
    for item in source[:ROW_LIMIT]:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        size = item.get("currentDBSizeMB")
        if (not isinstance(name, str) or not re.fullmatch(r"(?:federated:)?[\w.-]{1,128}", name)
                or _secret(name) or isinstance(size, bool)):
            continue
        try:
            mb = float(size)
        except (TypeError, ValueError, OverflowError):
            continue
        if math.isfinite(mb) and mb >= 0:
            names.add(name)
            rows.append({"index": name, "currentDBSizeMB": mb})
    if source and not rows:
        raise HTTPException(422, "The inventory has no usable currentDBSizeMB values for this account.")
    rows.sort(key=lambda row: (-row["currentDBSizeMB"], row["index"]))
    omitted = min(len(source), ROW_LIMIT) - len(rows)
    duplicates = len(names) != len(rows)
    return {
        "storage": "inventory", "tool": tool, "observed": int(time.time()),
        "columns": ["index", "currentDBSizeMB"], "rows": rows,
        "received": len(source), "limit": ROW_LIMIT, "limited": len(source) >= ROW_LIMIT,
        "skipped": omitted, "duplicates": duplicates,
        "federated": sum(row["index"].startswith("federated:") for row in rows),
        "partial": bool(outcome["truncated"] or duplicates or omitted),
    }
