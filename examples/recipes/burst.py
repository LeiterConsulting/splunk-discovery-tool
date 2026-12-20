"""Does the alignment of a five-minute alert change which bursts we see?

Uses Splunk Discovery Tool examples, Copyright (c) 2025 Leiter Consulting.
See ../../LICENSE for the MIT permission notice.
"""
from collections import Counter
from datetime import datetime, timezone

from ..fixture import load_example
from ..web_traffic import BUNDLE, run

SPAN = 300
TRIGGER_PCT = 30


def clock(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%H:%M")


def windows(example, offset):
    # Verify each service total and the original exchange before any exploration.
    measurement = run(example)["investigate"]
    args = example.inputs["request"]["params"]["arguments"]
    start, end = int(args["earliest_time"]), int(args["latest_time"])
    if type(offset) is not int or not 0 <= offset < SPAN:
        raise ValueError("Offset must be between zero and 299 seconds")
    result = []
    for t in range(start + offset, end - SPAN + 1, SPAN):
        events = [r for r in example.inputs["events"] if t <= int(r["_time"]) < t + SPAN]
        counts = Counter(r["service"] for r in events if r["is_error"] == "1")
        n = len(events)
        failures = sum(counts.values())
        result.append((clock(t), clock(t + SPAN), n, failures, dict(sorted(counts.items()))))
    if not offset and (sum(r[2] for r in result), sum(r[3] for r in result)) != (
        measurement["requests"], measurement["failures"]
    ):
        raise ValueError("Window totals do not reconcile with the reply")
    return measurement, result


def main():
    sample = load_example(BUNDLE)
    for offset in (0, 120):
        hour, rows = windows(sample, offset)
        if not offset:
            print(f"Synthetic web_demo, [{hour['earliest']}, {hour['latest']})")
            print(f"Verified {hour['failures']}/{hour['requests']} failed ({hour['failure_rate_pct']}%).")
            print(f"Hypothetical alert at >= {TRIGGER_PCT}% failures across all services.")
        print(f"\nOffset +{offset // 60} minutes, {len(rows)} complete five-minute windows (UTC)")
        alarms = 0
        for begin, end, n, failed, counts in rows:
            if not n:
                print(f"{begin}–{end} unknown, no requests")
                continue
            fired = 100 * failed >= TRIGGER_PCT * n
            alarms += fired
            detail = ", ".join(f"{s} {f}" for s, f in counts.items())
            print(f"{begin}–{end} {failed:2}/{n}  {failed / n:4.0%}  "
                  f"{'ALERT' if fired else '     '}  {detail}".rstrip())
        print(f"Alerts = {alarms}, evaluated requests = {sum(r[2] for r in rows)}")
    print("Partial edge windows omitted. The reply checks service totals only.")
    print("Individual timestamps and a common cause cannot be verified from these totals.")


if __name__ == "__main__":
    main()
