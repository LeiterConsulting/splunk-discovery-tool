"""Small, cited inventory answers from one authorized blueprint. No I/O."""

from __future__ import annotations

import re

from .index_activity import nonnegative_count


_SUBJECTS = {
    "version": r"(?:splunk(?: enterprise| cloud)? (?:platform )?(?:versions?|builds?)|versions? (?:of|is) splunk(?: enterprise| cloud)?)",
    "apps": r"(?:apps?|applications?)",
    "views": r"(?:views?|dashboards?)",
    "saved_searches": r"saved search(?:es)?",
    "macros": r"macros?",
    "lookups": r"lookups?",
    "data_models": r"data models?",
    "knowledge_objects": r"knowledge objects?",
    "users": r"users?",
    "indexes": r"index(?:es)?",
    "hosts": r"hosts?",
    "sourcetypes": r"source ?types?",
    "sources": r"sources?",
    "kv_collections": r"kv (?:store )?collections?",
}
_SUBJECT = re.compile(r"\b(?:" + "|".join(f"(?P<{key}>{expr})" for key, expr in _SUBJECTS.items()) + r")\b")
_KINDS = ("saved_searches", "views", "macros", "lookups", "data_models")
_DEFINITIONS = {"views", "saved_searches", "macros"}
_WORDS = set("""
    a about according actually all am an and are as at be both build by can captured collection configured could
    count counts coverage definitions deployment did discover discovered discovery do does environment
    find for found from full fully get give has have how i in inspect inspected inspection install
    installed instance inventory is it latest list listed many me my number of on or our please
    recorded report reports run running runs saved scope scoped see selected server show snapshot
    snapshots splunk tell that the there these this to total totals using version versus visible vs was we
    were what which with would you
""".split())
_PAIR_WORDS = set("across between change changed compare comparing contrast difference differences earlier later two".split())


def _topics(question: str, comparison: bool) -> list[str]:
    # Match the whole request. Leave names, filters, activity, live requests and decisions
    # to their own routes, even when they include the word "count".
    q = " ".join(question.lower().replace("’", "'").replace("what's", "what is").split())
    q = re.sub(r"\bapp[ -]scoped?\b", "scoped", q)
    q = re.sub(r"\bversion (?:are we|am i) (?:on|running|using)\b", "splunk version", q)
    if comparison:
        q = re.sub(r"\beach (?=report\b|run\b|snapshot\b)", "", q)
    if q.strip(".?!") == "inventory":
        return list(_SUBJECTS)
    subjects = list(dict.fromkeys(m.lastgroup for m in _SUBJECT.finditer(q)))
    if not subjects or re.search(r"[^a-z ,.?&!]", q):
        return []
    rest = set(re.findall("[a-z]+", _SUBJECT.sub(" ", q)))
    if rest - _WORDS - (_PAIR_WORDS if comparison else set()):
        return []
    # A grouping dimension, a filter or changed membership is not an inventory total.
    if re.search(r"\b(?:in|by|for|from|with|on) (?:the |a |an |this |my |our )?(?:splunk )?@",
                 _SUBJECT.sub("@", q)):
        return []
    if rest & {"change", "changed", "difference", "differences"} and subjects != ["version"] and not (
            rest & {"count", "counts", "number", "total", "totals"}):
        return []
    if rest & {"inspect", "inspected", "inspection", "scoped", "fully"} and not set(subjects) <= _DEFINITIONS:
        return []
    if ("version" in rest or "build" in rest) and "version" not in subjects:
        return []
    if comparison and re.search(r"\bindex (?!counts?\b|inventory\b|totals?\b)\w", q):
        return []
    if not (rest & {"many", "count", "counts", "total", "totals", "number", "inventory", "coverage"}
            or "version" in subjects or comparison):
        return []
    if "which" in rest and "version" not in subjects:
        return []
    return subjects


def inventory_question(question: str) -> bool:
    return bool(_topics(question, False))


def _obj(value):
    return value if isinstance(value, dict) else {}


def _paths(bp, *paths):
    """Cite only fields present in the saved file, including failed collection receipts."""
    found = []
    for path in paths:
        value = bp
        for key in path.split("."):
            if not isinstance(value, dict) or key not in value:
                break
            value = value[key]
        else:
            found.append(path)
    return " · ".join(dict.fromkeys(found)) or "overview"


def platform_evidence(bp: dict) -> tuple[str, str]:
    paths = ["discovery_step_status.platform_info.status"]
    info = _obj(_obj(bp.get("discovery_step_status")).get("platform_info"))
    if info.get("status", "ok") != "ok":
        return _paths(bp, *paths), "Splunk version unknown. Platform collection did not succeed."
    versions, builds = set(), set()
    for key in ("overview", "environment_profile"):
        section = _obj(bp.get(key))
        for field, pattern, values in (("splunk_version", r"[0-9]+(?:\.[0-9]+){1,5}(?:[-+][A-Za-z0-9.-]+)?", versions),
                                       ("splunk_build", r"[A-Za-z0-9.-]+", builds)):
            value = section.get(field)
            if not isinstance(value, str) or len(value) > 64 or value.lower() == "unknown" or not re.fullmatch(pattern, value):
                continue
            values.add(value)
            paths.append(key + "." + field)
    if len(versions) > 1:
        return _paths(bp, *paths), "Splunk version unknown. The saved version fields disagree."
    text = "Splunk version " + next(iter(versions), "unknown")
    if builds:
        text += " · build " + (next(iter(builds)) if len(builds) == 1 else "unknown")
    return _paths(bp, *paths), text + "."


def _listing(bp, topic):
    overview = _obj(bp.get("overview"))
    steps = _obj(bp.get("discovery_step_status"))
    step_name = ("knowledge_objects:" + topic if topic in _KINDS else
                 "installed_apps" if topic == "apps" else topic)
    step = _obj(steps.get(step_name))
    field = "knowledge_object_counts." + topic if topic in _KINDS else "total_" + topic
    value = nonnegative_count(_obj(overview.get("knowledge_object_counts")).get(topic)
                              if topic in _KINDS else overview.get(field))
    paths = ["overview." + field, "discovery_step_status." + step_name]
    limited = (step.get("truncated") is True or step.get("partial") is True or step.get("rows_confirmed") is False
               or step.get("status") in ("partial", "limited"))
    failed = step_name in steps and step.get("status") not in ("ok", "partial", "limited")
    complete = step.get("status") == "ok" and step.get("truncated") is False
    if topic == "apps":
        apps = _obj(_obj(bp.get("environment_profile")).get("installed_apps"))
        paths.extend(["environment_profile.installed_apps.status", "environment_profile.installed_apps.truncated",
                      "environment_profile.installed_apps.rows_confirmed"])
        failed |= apps.get("status", "ok") not in ("ok", "partial", "limited")
        complete |= apps.get("status") == "ok" and apps.get("truncated") is False
        limited |= (apps.get("truncated") is True or apps.get("status") in ("partial", "limited")
                    or apps.get("rows_confirmed") is False)
        items = apps.get("items")
        if isinstance(items, list) and all(isinstance(_obj(row).get("name"), str) and row["name"].strip() for row in items):
            paths.append("environment_profile.installed_apps.items")
            if value is None:
                value = len(items)
            elif value != len(items):
                failed = True
        # The gateway counts raw rows. Normalization can discard entries without usable names.
        raw = nonnegative_count(step.get("rows"))
        if raw is not None and value is not None and value < raw:
            limited = True
        if raw is not None and value is not None and value > raw:
            failed = True
    if topic in _KINDS and value is None and step.get("status") == "ok":
        value = nonnegative_count(step.get("rows"))
    flags_to_check = [topic, step_name]
    if topic == "knowledge_objects":
        # Alert candidates overlap saved searches and never add to this total.
        parts = ["knowledge_objects:" + key for key in _KINDS]
        receipts = [_obj(steps.get(key)) for key in parts]
        paths.extend("discovery_step_status." + key for key in parts)
        complete = all(row.get("status") == "ok" and row.get("truncated") is False
                       and row.get("rows_confirmed") is not False for row in receipts)
        limited |= any(receipts) and any(row.get("status") != "ok" or row.get("truncated") or row.get("partial")
                                         or row.get("rows_confirmed") is False for row in receipts)
        flags_to_check.extend(parts)
    for key in dict.fromkeys(flags_to_check):
        for root in ("overview", "discovery_metrics"):
            flags = _obj(_obj(bp.get(root)).get("truncated"))
            if flags.get(key) is True:
                limited = True
                paths.append(f"{root}.truncated.{key}")
    display = _obj(overview.get("count_display")).get(topic)
    if display == "Unknown":
        failed = True
        paths.append("overview.count_display." + topic)
    if value is not None and display == f"≥{value}":
        limited = True
        paths.append("overview.count_display." + topic)
    # A failed index listing aborts Discovery. Older reports can omit that required receipt.
    recorded_zero = complete or (topic == "indexes" and step_name not in steps)
    if failed or (value == 0 and (not recorded_zero or limited or step.get("rows_confirmed") is False)):
        value = None
    return paths, value, limited, complete


def recorded_total(bp: dict, key: str) -> int | str | None:
    """Keep the general Chat overview and its provider excerpt consistent with direct counts."""
    if key == "total_users":
        return None
    _, value, limited, _ = _listing(bp, key.removeprefix("total_"))
    return f"≥{value}" if limited and value is not None else value


def inventory_evidence(bp: dict, question: str, *, partial: bool = False,
                       comparison: bool = False) -> list[tuple[str, str]]:
    """One (source paths, answer) per topic. Never expose names, raw errors or object definitions."""
    from .report_brief import definition_coverage

    topics = _topics(question, comparison)
    coverage = definition_coverage(bp) if _DEFINITIONS.intersection(topics) else {}
    evidence = []
    for topic in topics:
        if topic == "version":
            evidence.append(platform_evidence(bp))
            continue
        if topic == "users":
            path = _paths(bp, "overview.user_scope", "capability_graph.operations_surface.users_scope",
                          "discovery_step_status.users", "overview.total_users")
            evidence.append((path, "Total users unknown. Discovery checks only the authenticated caller’s context."))
            continue
        paths, value, limited, complete = _listing(bp, topic)
        label = {"apps": "installed apps", "kv_collections": "KV Store collections"}.get(topic, topic.replace("_", " "))
        if value == 1:
            label = {"indexes": "index", "saved_searches": "saved search"}.get(topic, label[:-1])
        text = (f"Recorded {'≥' if limited else ''}{value} {label}." if value is not None
                else f"The {label} count is unknown.")
        if topic in {"hosts", "sources", "sourcetypes"}:
            text += " Scope covers caller-visible metadata over the last 24 hours of the saved run."
        if limited:
            text += " Collection was partial or unconfirmed. Reported counts are lower bounds."
        elif value is not None and not complete:
            text += " Collection coverage is unverified."
        if topic == "knowledge_objects" and value is not None:
            text += " Alert candidates overlap saved searches and are excluded from the total."
        if topic in _DEFINITIONS:
            text = "Standard listing · " + text
            paths.extend(["object_dependencies.objects", "object_dependencies.sources." + topic, "object_dependencies.limited"])
            counts = coverage.get(topic)
            if counts:
                noun = topic.replace("_", " ")
                if counts["listed"] == 1:
                    noun = "saved search" if topic == "saved_searches" else noun[:-1]
                text += (f" Dependency inventory · {counts['inspected']} of {counts['listed']} listed {noun} had evidence of full inspection. "
                         f"With both full inspection and app scope · {counts['scoped_inspected']}.")
                if value is not None and value != counts["listed"]:
                    text += " These listings can cover different namespaces. Do not add their counts."
                if partial or counts["limited"]:
                    text += " Definition coverage is partial or unverified."
                if counts["inspected"] < counts["listed"]:
                    text += " Unconfirmed inspection outcomes remain unknown."
            else:
                text += " Dependency inventory · listing and full inspection counts unknown."
            if topic == "views" and re.search(r"\bdashboards?\b", question, re.I):
                text += " The dashboard count is unknown because the view listing can include other views."
        evidence.append((_paths(bp, *paths), text.strip()))
    return evidence
