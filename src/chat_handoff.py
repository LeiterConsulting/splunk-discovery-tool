"""Reviewable shift notes from the recorded index investigation. Never consume chat prose or raw events."""
import hashlib
import json
import re
import time
from datetime import datetime, timezone

from cryptography.fernet import InvalidToken

from chat_search import INDEX_RANKING
from incognito import patterns
from workbench.environment import environment


COUNT = re.compile(r"\| tstats count as event_count where index=([A-Za-z0-9_][A-Za-z0-9_.-]{0,119})")
LIMITS = ("row_limit", "count", "limit", "max_results")


def _source(context):
    return hashlib.sha256(context.encode()).hexdigest() if context else None


def seal(cipher, binding, steps, *, ranking=None, ranked=None, direct=False, private=False):
    """Carry only server-observed fixed-window aggregates across reloads, scoped like a direct check."""
    if not binding or not 1 <= len(steps) <= 2:
        return None
    observations = []
    for step in steps:
        query = step["query"]
        count = COUNT.fullmatch(query)
        if not count and (query != INDEX_RANKING or len(steps) != 1 or direct):
            return None
        if step["state"] not in ("returned", "at_limit", "partial", "empty"):
            return None
        bounds = step["bounds"]
        start, end = (str(bounds.get(k + "_time", bounds.get(k))) for k in ("earliest", "latest"))
        if not all(re.fullmatch(r"[1-9][0-9]{0,9}", t) for t in (start, end)):
            return None
        if not 0 < int(end) - int(start) <= 30 * 86400 or not (direct or step.get("rolling_start")):
            return None
        observations.append(dict(
            query=query, index=count[1] if count else None, start=start, end=end,
            observed=step.get("observed_at") or int(time.time()), state=step["state"], rows=step.get("rows"),
            count=step.get("event_count") if step["state"] == "returned" else None,
            limit=next((bounds[k] for k in LIMITS if k in bounds), None),
        ))
    if len(observations) == 2 and (steps[0]["query"] != steps[1]["query"] or direct):
        return None
    record = dict(binding=binding, source=_source(ranking), ranked=ranked, direct=direct,
                  private=bool(private), observations=observations)
    return cipher.encrypt(json.dumps(record, ensure_ascii=False).encode()).decode()


def open_evidence(cipher, binding, context, check=None, first_check=None):
    """A direct result must belong to this exact dispatch, even if two windows happen to match."""
    try:
        root = json.loads(cipher.decrypt(context.encode()))
        results = [json.loads(cipher.decrypt(token.encode())) for token in (first_check, check) if token]
    except (InvalidToken, ValueError, TypeError):
        return None
    if not binding or root["binding"] != binding or root["direct"] or (first_check and not check):
        return None
    for result in results:
        original, current = root["observations"][0], result["observations"][0]
        if (not result["direct"] or result["binding"] != binding or not root["source"]
                or root["source"] != result["source"] or original["query"] != INDEX_RANKING
                or (original["start"], original["end"]) != (current["start"], current["end"])):
            return None
        if len(root["observations"]) > 1:
            previous = root["observations"][-1]
            if (previous["query"] != current["query"] or previous["observed"] > current["observed"]
                    or first_check == check):
                return None
        root["observations"].append(current)
        root["private"] |= result["private"]
    return root


def safe_text(text):
    """Only plain, single-line annotations. Links come exclusively from the workspace link builder."""
    return (text.isprintable() and not re.search(
        r"(?i)://|www\.|%[0-9a-f]{2}|\b(?:_raw|authorization|cookie|bearer|password|passwd|api[_-]?key|"
        r"access[_-]?token|secret|token|session[_-]?key|private[_-]?key)\b|[<>]|(?:^|\s)//", text
    ) and not any(p.search(text) for p in patterns.SECRET_PATTERNS)
            and not any(patterns.looks_like_generated_token(m["value"]) for m in patterns.token_candidates(text)))


def consumer_hint(directory, index, masked):
    """One cited direct reference is a lead, never proof that an object executed or was impacted."""
    if not index:
        return None
    view = environment(directory)
    if not view["history"]:
        return None
    kinds = {"saved_searches": "saved search", "alerts": "alert", "views": "dashboard"}
    hits = [o for o in view["objects"] if o["kind"] in kinds and index in o["direct"] and not o["disabled"]]
    if not hits:
        return None
    obj = min(hits, key=lambda o: (o["kind"] != "saved_searches", o["app"], o["name"]))
    item = kinds[obj["kind"]]
    name = f'{obj["app"]} / {obj["name"]}'
    if not masked and len(name) <= 220 and safe_text(name):
        item += f" “{name}”"
    # The report ID is a local Discovery run stamp. It is not the event-time window.
    stamp = re.search(r"(\d{8}_\d{6})\.json$", view["history"][0]["report"])
    if stamp:
        return (f"Potential consumer · {item} directly references this index in Discovery report {stamp[1]}. "
                "Execution and impact are unverified.")


def _utc(epoch):
    return datetime.fromtimestamp(int(epoch), timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _events(count, *, signed=False):
    value = int(count)
    number = f"{value:+,}" if signed else f"{value:,}"
    return f"{number} event" if abs(value) == 1 else f"{number} events"


def _measurement(step):
    if step["state"] == "empty":
        return "No rows returned. Activity is unknown."
    if step["state"] == "partial":
        return "Partial result. No reliable total."
    if step["state"] == "at_limit":
        return "Response reached its row limit. Coverage is uncertain."
    if step["index"]:
        return f'{_events(step["count"])} measured' if step["count"] is not None else "Count unconfirmed."
    rows = step["rows"]
    if type(rows) is not int or rows < 0:
        return "Index group count unconfirmed."
    return "1 index group returned" if rows == 1 else f"{rows} index groups returned"


def render(evidence, *, label, masked, note, consumer, links):
    """Render the reviewed clipboard text. Only the pre-checked note can contain user prose.

    Masked consumer hints contain a fixed kind and numeric report stamp only.
    Keep other interpolations to typed measurements, constants and placeholders.
    """
    steps = evidence["observations"]
    first, last = steps[0], steps[-1]
    ranked = first["query"] == INDEX_RANKING
    index = last["index"]
    shown = "INDEX_1" if index and masked else index
    lines = ["Shift handoff · Index activity", "Environment · " + ("Name withheld" if masked else label)]
    if masked:
        lines.append("Names masked. Replace INDEX_1 locally before running the SPL." if index else "Names masked.")
    if note:
        lines.append("Operator note · " + note)
    for i, step in enumerate(steps):
        title = "Original ranking" if not step["index"] else ("Direct check" if ranked else "Event count")
        if ranked and i and len(steps) == 3:
            title = "First direct check" if i == 1 else "Latest direct check"
        if not ranked and len(steps) > 1:
            title += f" {i + 1} of {len(steps)}"
        lines.extend(["", title + " · " + _measurement(step),
                      f'Window · {_utc(step["start"])} to {_utc(step["end"])}',
                      f'Observed · {_utc(step["observed"])}'])
        if step["limit"] is not None:
            limit = str(step["limit"])
            if not re.fullmatch(r"[0-9]{1,9}", limit):
                limit = "unconfirmed"
            lines.append(f'MCP row limit · {limit} (separate from the SPL)')
        lines.append("SPL · " + (f"| tstats count as event_count where index={shown}" if step["index"] else INDEX_RANKING))
        if links[i] and not masked:
            lines.append("Open original in Splunk · " + links[i])
    lines.append("")
    if ranked:
        lines.append("Scope · index=* returns up to 25 groups here. Internal or lower-ranked indexes may be absent.")
        if index and evidence["ranked"] is not None:
            counts = evidence["ranked"]
            if index not in counts:
                lines.append(f"{shown} was absent from the ranking. Its original count is unknown.")
            elif counts[index] is not None and first["state"] == "returned":
                before = int(counts[index])
                lines.append(f"Original observation for {shown} · {_events(before)} in the ranking")
                if last["count"] is not None and len(steps) == 2:
                    delta = int(last["count"]) - before
                    lines.append(f"Difference · {_events(delta, signed=True)} for the same index and interval")
            else:
                lines.append(f"{shown} appeared in the ranking. Its ranked count is unconfirmed.")
        if len(steps) == 3:
            earlier = steps[1]["count"]
            if earlier is not None and last["count"] is not None:
                delta = int(last["count"]) - int(earlier)
                lines.append(f"Difference · {_events(delta, signed=True)} between the first and latest direct checks")
            else:
                lines.append("A direct count is incomplete. The difference is unknown.")
    elif len(steps) == 2:
        lines.append("Compare each window separately. Overlapping totals cannot be added.")
    if consumer:
        lines.append(consumer)
    if not index:
        conclusion = "An omitted index can still be active."
        next_check = "Count the missing index directly in the same window."
    elif last["count"] is None:
        conclusion = "Activity is unconfirmed. Missing rows do not establish zero events."
        next_check = "Check permissions and search completion, then repeat the exact interval."
    elif int(last["count"]) == 0:
        conclusion = "Zero events were visible to this account in that window."
        next_check = "Verify index access and ingestion before declaring an interruption."
    else:
        conclusion = "Events were visible in the window. A shorter ingestion interruption remains possible."
        next_check = "Review hourly activity and ingestion delay in the same interval."
    lines.extend(["Conclusion · " + conclusion, "Next check · " + next_check,
                  "Use your own Splunk access and the recorded UTC bounds. Permissions and late arrivals can change results."])
    return "\n".join(lines)
