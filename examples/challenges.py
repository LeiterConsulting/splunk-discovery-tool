"""Replay three fixed investigations from synthetic batches. No SPL interpreter or client."""

import argparse
import json
import re
from collections import Counter
from pathlib import Path

from .fixture import Example, load_example


FIXTURES = Path(__file__).with_name("fixtures")
CASES = ("missing-index", "changing-count", "hidden-outage")
DAY = 1767225600  # 2026-01-01 00:00 UTC
HOUR = 3600
START = DAY + 10 * HOUR
END = START + HOUR
FIRST, REPEAT = END + 60, END + 360


def _batches(rows):
    for row in rows:
        if (row.keys() != {"index", "_time", "_indextime", "events"}
                or not re.fullmatch(r"[a-z_][a-z0-9_]*", row["index"])
                or not all(re.fullmatch(r"[0-9]+", row[key]) for key in ("_time", "_indextime", "events"))):
            raise ValueError("Invalid activity batch")
        event, arrival, count = (int(row[key]) for key in ("_time", "_indextime", "events"))
        if not DAY <= event <= arrival < DAY + 24 * HOUR or count < 1:
            raise ValueError("Invalid batch time or count")
        yield row["index"], event, arrival, count


def _checks(slug, batches):
    # A row stands for identical events. Event windows are half open. Each
    # observation sees only batches indexed by that instant in the simulation.
    def check(key, query, rows, start=START, end=END, observed=REPEAT, limit=100):
        data = {"results": rows[:limit]}
        if len(rows) > limit:
            data.update(truncated=True, total_rows=len(rows))
        args = dict(query=query, earliest_time=str(start), latest_time=str(end), row_limit=limit)
        envelope = {"jsonrpc": "2.0", "id": f"{slug}-{key}"}
        return {
            "id": key, "observed_at": observed,
            "request": dict(envelope, method="tools/call", params=dict(name="splunk_run_query", arguments=args)),
            "response": dict(envelope, result={"isError": False, "structuredContent": {"status_code": 200, **data}}),
        }

    if slug == "missing-index":
        counts = Counter()
        for index, event, arrival, n in batches:
            if START <= event < END and arrival <= REPEAT:
                counts[index] += n
        # This fixture's wildcard scope excludes internal indexes.
        ranking = [{"index": name, "count": n} for name, n in counts.most_common() if not name.startswith("_")]
        query = "| tstats count where index=* by index | sort 0 - count"
        return [
            check("rank", query + " | head 2", ranking[:2]),
            check("scope", query, ranking),
            check("direct", "| tstats count as event_count where index=_internal", [{"event_count": counts["_internal"]}]),
        ]
    if slug == "changing-count":
        query = "| tstats count as event_count where index=edge_demo"
        arrivals = [(arrival, n) for index, event, arrival, n in batches
                    if index == "edge_demo" and START <= event < END]
        first = sum(n for arrival, n in arrivals if arrival <= FIRST)
        repeat = sum(n for arrival, n in arrivals if arrival <= REPEAT)
        late = sum(n for arrival, n in arrivals if FIRST < arrival <= REPEAT)
        return [
            check("first", query, [{"event_count": first}], observed=FIRST),
            check("repeat", query, [{"event_count": repeat}]),
            check("arrivals", f"index=edge_demo | where _indextime > {FIRST} AND _indextime <= {REPEAT}"
                  " | stats count AS late_events", [{"late_events": late}]),
        ]
    if slug == "hidden-outage":
        tomorrow = DAY + 24 * HOUR
        observed = tomorrow + 300
        hours = Counter()
        for index, event, arrival, n in batches:
            if index == "signal_demo" and DAY <= event < tomorrow and arrival <= observed:
                hours[event // HOUR * HOUR] += n
        rows = [{"_time": hour, "event_count": n} for hour, n in sorted(hours.items())]
        query = "| tstats count as event_count where index=signal_demo"
        hourly = query + " by _time span=1h | sort 0 _time"
        gap = DAY + 14 * HOUR
        return [
            check("day", query, [{"event_count": sum(hours.values())}], DAY, tomorrow, observed),
            check("limited", hourly, rows, DAY, tomorrow, observed, limit=6),
            check("hourly", hourly, rows, DAY, tomorrow, observed),
            check("gap", query, [{"event_count": hours[gap]}], gap, gap + HOUR, observed),
        ]
    raise ValueError("Unknown investigation")


def replay(example: Example) -> dict:
    slug = example.manifest["id"]
    lesson = example.inputs["lesson"]
    exchanges = _checks(slug, list(_batches(example.inputs["activity"])))
    if [c["id"] for c in lesson["checks"]] != [e["id"] for e in exchanges]:
        raise ValueError("Lesson steps do not match the checks")
    choices = lesson["choices"]
    answers = [c["id"] for c in choices if c["hint"] == ""]
    if len(answers) != 1 or len({c["id"] for c in choices}) != len(choices):
        raise ValueError("Expected one answer and distinct choices")
    checks = {}
    for exchange in exchanges:
        content = exchange["response"]["result"]["structuredContent"]
        checks[exchange["id"]] = {k: v for k, v in content.items() if k != "status_code"}
    example.verify({"investigate": {"checks": checks, "answer": answers[0]}})
    return {"manifest": example.manifest, "inputs": example.inputs, "exchanges": exchanges,
            "expected": example.expected}


def challenges(names=CASES) -> dict:
    result = {}
    for name in names:
        example = load_example(FIXTURES / name)
        if example.manifest["id"] != name:
            raise ValueError("Wrong example ID")
        result[name] = replay(example)
        result[name]["activityCSV"] = (FIXTURES / name / example.manifest["inputs"]["activity"]).read_text(encoding="utf-8")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=CASES, nargs="?")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    data = challenges([args.case] if args.case else CASES)
    if args.json:
        # Escape Unicode so a redirected Windows console still emits valid UTF-8 JSON.
        print(json.dumps(data, indent=2))
    else:
        for case in data.values():
            print(case["manifest"]["title"], "·", len(case["exchanges"]), "checks verified")
