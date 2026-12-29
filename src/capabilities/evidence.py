"""Project scoped reports and bounded query results into evidence for inert packages.

No file, service or model access. The host selects the report and verifies the
search receipt. A manifest may select known measurements, never arbitrary paths.
"""

from __future__ import annotations

from datetime import datetime
import re

from discovery.index_activity import nonnegative_count
from discovery.report_brief import activity_breakdown


_INVENTORY = {
    # Use the collector key for truncation too. The knowledge_objects total spans multiple collectors.
    **{key: ("total_" + key, key) for key in ("indexes", "hosts", "sources", "sourcetypes")},
    "saved_searches": ("knowledge_object_counts.saved_searches", "knowledge_objects:saved_searches"),
}
_ACTIVITY = {"checked_indexes": "checked", "active_indexes": "active"}
_MAX_COUNT = 2**53 - 1  # Exact in JSON consumers that use JavaScript numbers.
_PACK_THRESHOLD = object()  # Legacy direct callers. The HTTP route always supplies the user's choice.


def _object(value):
    return value if isinstance(value, dict) else {}


def _inventory_observation(report, surface):
    path, step_key = _INVENTORY[surface]
    overview = _object(report.get("overview"))
    value = overview
    for field in path.split("."):
        value = _object(value).get(field)
    count = nonnegative_count(value)
    step = _object(_object(report.get("discovery_step_status")).get(step_key))
    rows = nonnegative_count(step.get("rows"))
    if (count is None or count > _MAX_COUNT or step.get("status") not in (None, "ok")
            or step.get("error") or ("rows" in step and rows != count)):
        return None
    metrics = _object(report.get("discovery_metrics"))
    complete = (step.get("status") == "ok" and step.get("truncated") is False
                and step.get("rows_confirmed") is True and rows == count
                and all(_object(node.get("truncated")).get(step_key, False) is False
                        for node in (overview, metrics)))
    # Earlier collectors flattened missing results into an empty list. Preserve
    # historical positive counts as partial, but never infer a zero from them.
    if not complete and not count:
        return None
    return dict(path="overview." + path, value=count, complete=complete,
                step_path="discovery_step_status." + step_key if step else None)


def _saved_observation(report, surface, activity):
    if surface in _INVENTORY:
        return _inventory_observation(report, surface)
    if surface in _ACTIVITY and activity:
        return dict(path="discovery_metrics.freshness." + surface, value=activity[_ACTIVITY[surface]],
                    complete=True, step_path="discovery_step_status.analytics:recent_index_activity")
    return None


def build_profile(manifest: dict, blueprint: dict) -> dict:
    """Read measurements only. A recorded observation is never an assessment."""
    report = _object(blueprint)
    source = {}
    stamp = report.get("generated_at")
    if isinstance(stamp, str) and len(stamp) <= 40:
        try:
            source["generated_at"] = datetime.fromisoformat(stamp).isoformat()
        except ValueError:
            pass
    activity = None
    if any(rule["surface"] in _ACTIVITY for area in manifest["areas"] for rule in area["rules"]):
        # Use the same typed event ledger and exact time reconciliation as the report reader.
        activity = activity_breakdown(report)
        if activity and activity["typed"] and activity["bounds"]:
            start, end = activity["bounds"]
            source["activity_window"] = dict(earliest_epoch=start, latest_epoch=end)
        else:
            activity = None

    areas = []
    for area in manifest["areas"]:
        evidence = []
        limits = list(area["limitations"])
        for rule in area["rules"]:
            item = _saved_observation(report, rule["surface"], activity)
            label = rule["label"]
            if item is None:
                limits.append(f"{label} — no verifiable measurement in this report.")
                continue
            evidence.append(dict(item, label=label))
            if not item["complete"]:
                limits.append(f"{label} — collection was limited or its completion could not be verified.")
        status = "unknown"
        if evidence:
            full = len(evidence) == len(area["rules"]) and all(item["complete"] for item in evidence)
            status = "observed" if full else "partial"
        areas.append(dict(id=area["id"], title=area["title"], claim=area["claim"], status=status,
                          evidence=evidence, limitations=limits, next_check=area["next_check"],
                          pack_ids=[p["id"] for p in manifest["packs"] if p["control_area"] == area["id"]]))
    return dict(has_data=bool(report), framework=manifest["framework"], version=manifest["version"],
                non_authoritative=True, source=source, areas=areas)


def compare(current_profile: dict, baseline_profile: dict) -> dict:
    """Display comparable recorded counts. Missing or partial values never yield a delta."""
    baseline = {a["id"]: a for a in baseline_profile.get("areas", [])}
    same_rules = all(current_profile.get(k) == baseline_profile.get(k) for k in ("framework", "version"))
    limits = ["Counts describe each saved run. Check access, scope and collection windows before interpreting a change."]
    if not same_rules:
        limits.append("The reports use different rules. Differences were withheld.")
    areas = []
    for current in current_profile.get("areas", []):
        previous = baseline.get(current["id"], {})
        before = {e["path"]: e for e in previous.get("evidence", [])}
        after = {e["path"]: e for e in current["evidence"]}
        changes = []
        for path, item in (before | after).items():
            old, new = before.get(path, {}), after.get(path, {})
            delta = None
            if same_rules and old.get("complete") is True and new.get("complete") is True:
                delta = new["value"] - old["value"]
            changes.append(dict(path=path, label=item["label"], baseline=old.get("value"),
                                current=new.get("value"), delta=delta))
        areas.append(dict(id=current["id"], title=current["title"], current_status=current["status"],
                          baseline_status=previous.get("status", "unknown"), changes=changes))
    return dict(areas=areas, limitations=limits)


def _count(value):
    # Splunk may serialize numeric fields as strings. Never coerce bool, null or fractions.
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,16}", value):
        value = int(value)
    return value if type(value) is int and 0 <= value <= _MAX_COUNT else None


def _epoch(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,11}(?:\.[0-9]{1,9})?", value):
        value = float(value)
    return value if type(value) in (float, int) and 0 <= value < 32503680000 else None


def _aggregate(pack, row):
    """Validate one aggregate and project only its expected numeric fields."""
    count = _count(row.get("match_count"))
    sample = dict(match_count=count, observed_at_epoch=_epoch(row.get("observed_at_epoch")))
    optional = set()
    if pack["kind"] == "events":
        sample.update(earliest_epoch=_epoch(row.get("earliest_epoch")), latest_epoch=_epoch(row.get("latest_epoch")))
        if count:
            sample["newest_event_epoch"] = _epoch(row.get("newest_event_epoch"))
        else:
            optional.add("newest_event_epoch")
    elif pack["kind"] == "settings":
        sample.update(inspected_count=_count(row.get("inspected_count")), checked_count=_count(row.get("checked_count")))
        if "range" in pack:
            low, high = pack["range"]["min"], pack["range"]["max"]
            if count:
                sample.update({key: _count(row.get(key)) for key in (low, high)})
            else:
                optional.update((low, high))
    else:
        return None
    if (None in sample.values() or set(row) - sample.keys() - optional
            or any(row.get(key) not in (None, "") for key in optional)):
        return None
    if pack["kind"] == "settings":
        if not (count <= sample["checked_count"] <= sample["inspected_count"] <= pack["input_limit"]):
            return None
        if "range" in pack and (count != sample["checked_count"] or (count and sample[low] > sample[high])):
            return None
    return sample


def summarize(pack: dict, rows: list, *, complete: bool, window_seconds: int, paged: bool = False,
              cadence_minutes=_PACK_THRESHOLD) -> dict:
    """Require positive host confirmation as well as evidence consistent with the pack."""
    events = pack["kind"] == "events"
    result = dict(kind=pack["kind"], search_complete=complete is True, row_count=len(rows) if isinstance(rows, list) else 0,
                  findings=[], sample_rows=[], limitations=list(pack["limitations"]), next_check=pack["next_check"])

    def finish(status, headline):
        return dict(result, status=status, headline=headline, complete=status in ("observed", "stale", "gap"))

    if events:
        if cadence_minutes is _PACK_THRESHOLD:
            threshold = pack.get("freshness_seconds")
            cadence_minutes = threshold // 60 if threshold is not None else None
        else:
            threshold = cadence_minutes * 60 if cadence_minutes is not None else None
        result.update(freshness_seconds=threshold, window_seconds=window_seconds, cadence_minutes=cadence_minutes,
                      cadence_status="not_set" if threshold is None else "unverified")
        if type(window_seconds) is not int or window_seconds <= 0:
            return finish("unknown", "The requested event window could not be verified.")
        if threshold is not None and threshold > window_seconds:
            result["cadence_status"] = "window_too_short"
            result["limitations"].append(
                "The expected cadence exceeds this window. Choose a longer window to assess cadence."
            )
    else:
        result["limitations"].append("Current settings snapshot only. No event window applies.")

    sample = None
    if isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict):
        sample = _aggregate(pack, rows[0])
    if not sample:
        if complete is not True:
            return finish("partial", "The check returned no verifiable aggregate. Coverage is unknown.")
        return finish("unknown", "The expected aggregate was missing or inconsistent.")

    # Keep measurements visible even when the gateway attests only to row delivery.
    # Neither the count nor a matching time range establishes search completion.
    result["sample_rows"] = [sample]
    result["observed_at_epoch"] = sample["observed_at_epoch"]
    count = sample["match_count"]
    result["findings"].append(f"{pack['count_label']} · {count:,}")
    unverified = "Provisional measurements only. The gateway did not confirm complete coverage."
    if events:
        start, end = sample["earliest_epoch"], sample["latest_epoch"]
        result.update(earliest_epoch=start, latest_epoch=end)
        if end - start != window_seconds or end > sample["observed_at_epoch"]:
            return finish("out_of_scope", "The returned search bounds do not match the requested interval.")
        if not count:
            if complete is not True:
                return finish("partial", "The search reported zero matches. Incomplete coverage could hide events.")
            return finish("gap", "No matches in this caller’s verified search window.")
        newest = sample["newest_event_epoch"]
        result["newest_event_epoch"] = newest
        if not start <= newest < end:
            return finish("out_of_scope", "The newest event falls outside the verified search window.")
        if complete is not True:
            return finish("partial", unverified)
        age = end - newest
        result["age_seconds"] = age
        result["findings"].append(f"Newest event age at window end · {age:,} seconds.")
        if threshold is None:
            return finish("observed", "Matching events were found. No expected cadence was set.")
        if threshold > window_seconds:
            return finish("observed", "Matching events were found. The window is too short to assess cadence.")
        unit = "minute" if cadence_minutes == 1 else "minutes"
        result["findings"].append(f"Selected cadence · {cadence_minutes:,} {unit}.")
        result["limitations"].append("The newest match alone cannot establish regular delivery for every feed.")
        if age > threshold:
            result["cadence_status"] = "exceeded"
            return finish("stale", "The newest match was older than the selected cadence at window end.")
        result["cadence_status"] = "within"
        return finish("observed", "The newest match was within the selected cadence at window end.")

    inspected, checked = sample["inspected_count"], sample["checked_count"]
    result["findings"].append(f"Readable settings · {checked:,} of {inspected:,} returned.")
    if count and "range" in pack:
        span = pack["range"]
        result["findings"].append(f"{span['label']} · {sample[span['min']]:,} to {sample[span['max']]:,}")
    capped = inspected == pack["input_limit"] and not paged
    if capped:
        result["limitations"].append(f"The snapshot reached its {inspected:,}-entry limit. Other settings may be missing.")
    if checked < inspected:
        result["limitations"].append(f"{inspected - checked:,} returned settings could not be evaluated.")
    if capped or checked < inspected:
        return finish("partial", "These counts cover only the evaluated settings.")
    if complete is not True:
        return finish("partial", unverified)
    if not inspected:
        return finish("unknown", "No visible settings were available for inspection.")
    if not count:
        return finish("gap", "No settings matched the filter in this caller’s snapshot.")
    return finish("observed", "The snapshot contains matching settings.")
