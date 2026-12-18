"""Conservative dashboard guidance from normalized Inspect metadata only."""
from __future__ import annotations

import re

IDENTIFIER = re.compile(r"(?:^|[_. ])(?:id|guid|uuid|port|status|code|zip|time|timestamp|epoch|year|month|day|ip|key)(?:$|[_. ])|(?:Id|ID|Code)$")
TIME = {"_time", "time", "timestamp", "date", "day", "hour"}
BINDING = re.compile(r"\b(measure|dimension) \[([^\]]+)\]", re.I)


def eligible(profile):
    rows = (profile.get("sample") or {}).get("rows", 0)
    measures, groups = [], []
    for field in profile.get("fields", []):
        name = field["name"]
        if (not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]{0,47}", name) or name.startswith("_raw")
                or field["multivalue"] or field["present"] < max(3, rows * .8)):
            continue
        role = field.get("role", "").lower()
        temporal = name.lower() in TIME or role in ("time", "timestamp")
        if temporal or ((not field["numeric"] or role in ("dimension", "category")) and
                        not re.search(r"(^|_)(id|uuid|guid|key|token|session)($|_)", name, re.I)):
            groups.append((not temporal, name))
        elif (field["numeric"] == field["present"] and role not in ("identifier", "id")
              and not IDENTIFIER.search(name.lower()) and not IDENTIFIER.search(name)):
            measures.append(name)
    return measures, [name for _, name in sorted(groups)]


def assessment(profile):
    sample = profile.get("sample") or {}
    rows = sample.get("rows", 0)
    if not rows:
        reason = ("No matching rows. Widen the time range or select another source."
                  if profile.get("status") == "empty" else "Coverage is unconfirmed. Retry inspection before drawing conclusions.")
    elif sample.get("completion") != "complete":
        reason = "Incomplete sample. Narrow the search or time range and inspect again."
    elif rows < 3:
        reason = "Too few rows for a comparison. Break the search down by time or category."
    else:
        measures, groups = eligible(profile)
        if measures and groups:
            # Inspect describes numeric coverage, not the domain. Only offer this
            # template for a fully populated flag and ask for semantic review.
            if ("is_error" in measures and "_time" in groups and "service" in groups
                    and all(f["present"] == rows for f in profile["fields"]
                            if f["name"] in ("is_error", "_time", "service"))):
                panels = [
                    "Single value for total requests. Count the source rows.",
                    "Single value for total failures. Sum measure [is_error].",
                    "Line chart of the sum of measure [is_error] over dimension [_time].",
                    "Grouped bars by dimension [service] comparing row count to the sum of measure [is_error].",
                ]
                return {"message": "Confirm each row represents one request and is_error is 1 for failure and 0 for success.",
                        "pages": [{"name": "Service comparison", "panels": panels}]}
            m, g = measures[0], groups[0]
            temporal = g.lower() in TIME or any(
                f["name"] == g and f.get("role") in ("time", "timestamp") for f in profile["fields"])
            chart = "Chronological line chart" if temporal else "Descending horizontal bar chart for the top 10 groups"
            panels = [
                f"Single value for the maximum observed measure [{m}] over the selected window.",
                f"Single value for the distinct count of dimension [{g}] with a non-null measure [{m}].",
                f"{chart} of maximum measure [{m}] by dimension [{g}]. Keep the source grain.",
                f"Detail table of dimension [{g}], minimum and maximum measure [{m}] per group. Sort by maximum descending.",
            ]
            return {"message": f"{m} by {g} supports a comparison. Check that the groups vary and maxima are meaningful.",
                    "pages": [{"name": "Overview", "panels": panels}]}
        reason = ("Include a time or category field for comparison." if measures
                  else "Include a numeric measure other than an identifier. Check missing or multivalue fields.")
    return {"message": reason, "pages": []}


def binding_problem(brief, profile):
    """Only the explicit field notation asserts a typed binding. Free prose stays advisory."""
    pairs = [pair for page in brief["pages"] for panel in page["panels"] for pair in BINDING.findall(panel)]
    if not pairs:
        return ""
    if not profile or (profile.get("sample") or {}).get("completion") != "complete":
        return "Inspect this exact source and time range again to verify the panel fields."
    measures, groups = eligible(profile)
    for role, name in pairs:
        if name not in (measures if role.lower() == "measure" else groups):
            return "A panel field no longer matches inspection. Review the measure and dimension before Create."
    return ""
