"""A bounded reading of one authorized blueprint. Never call a provider or return raw report text."""

from datetime import datetime, timezone
import re

from discovery_dependencies import MAX_REFS
from workbench.environment import MAX_OBJECTS, MAX_REFERENCES

from . import alerts
from .index_activity import metric_points, nonnegative_count
from .inventory_facts import _listing, platform_evidence
from .report_brief import activity_breakdown, definition_coverage


def _obj(value):
    return value if isinstance(value, dict) else {}


def _present(bp, path):
    value = bp
    for key in path.split("."):
        if not isinstance(value, dict) or key not in value:
            return False
        value = value[key]
    return True


def _complete(step):
    return (step.get("status") == "ok" and step.get("truncated") is False
            and step.get("rows_confirmed") is not False and not step.get("partial"))


def _platform_roles(overview, profile):
    # Only expose known platform role labels. Caller roles and hostnames stay in the report.
    known = {"indexer", "search_head", "search_peer", "deployment_server", "deployment_client",
             "cluster_manager", "cluster_master", "cluster_peer", "cluster_slave", "cluster_search_head",
             "kv_store", "license_master", "license_manager", "license_slave", "license_peer",
             "shc_member", "shc_deployer", "shc_captain", "heavy_forwarder", "management_console"}
    roles = profile.get("server_roles") or overview.get("server_roles")
    if not isinstance(roles, list) or not roles or not all(isinstance(r, str) and r.strip() for r in roles):
        return None
    labels = sorted(set(roles) & known)
    other = len(set(roles)) - len(labels)
    return ", ".join([r.replace("_", " ") for r in labels] + ([f"{other} other"] if other else []))


def _ledger_counts(bp):
    summary = _obj(bp.get("finding_ledger_summary"))
    ledger = bp.get("finding_ledger")
    if not summary or not isinstance(ledger, list):
        return None
    total = included = 0
    for row in summary.values():
        kept = nonnegative_count(_obj(row).get("included"))
        found = nonnegative_count(_obj(row).get("total"))
        if kept is None or found is None or kept > found:
            return None
        total += found
        included += kept
    if included == len(ledger):
        return included, total


def _references(graph):
    """Count distinct literal index names in saved definitions, excluding overlapping alert rows."""
    names = set()
    rows = graph.get("objects")
    if not isinstance(rows, list) or not rows or len(rows) > MAX_OBJECTS:
        return None
    budget = MAX_REFERENCES
    for row in rows:
        if _obj(row).get("kind") not in ("views", "saved_searches", "macros", "data_models"):
            continue
        refs = row.get("refs")
        if not isinstance(refs, list) or len(refs) > min(MAX_REFS, budget):
            return None
        budget -= len(refs)
        for ref in refs:
            if not isinstance(ref, (list, tuple)) or len(ref) != 2:
                return None
            if ref[0] == "index":
                if not isinstance(ref[1], str) or not re.fullmatch(r"[\w.:/@-]{1,160}", ref[1]):
                    return None
                names.add(ref[1])
    return len(names)


def _daily_events(bp):
    # Report the recorded buckets only. A relative seven-day search need not
    # end at the exact timestamp of the independently measured activity check.
    ledger = bp.get("finding_ledger")
    if not isinstance(ledger, list):
        return None
    samples = [_obj(row).get("data") for row in ledger
               if _obj(_obj(row).get("data")).get("analytics_id") == "daily_event_trend"]
    if len(samples) != 1:
        return None
    sample = _obj(samples[0].get("data"))
    days = sample.get("daily_volumes")
    if sample.get("complete_days") != 7 or not isinstance(days, list) or len(days) != 7:
        return None
    times = set()
    total = 0
    for day in days:
        stamp = _obj(day).get("_time")
        count = _obj(day).get("count")
        if (not isinstance(stamp, (int, float, str)) or not str(stamp).strip()
                or not re.fullmatch(r"[0-9]{1,20}", str(count))):
            return None
        times.add(str(stamp))
        total += int(count)
    return total if len(times) == 7 else None


def environment_briefing(bp: dict, *, partial: bool = False) -> dict:
    """Return display-ready facts and suggestions. A path only cites a field present in this run."""
    bp = _obj(bp)
    overview = _obj(bp.get("overview"))
    profile = _obj(bp.get("environment_profile"))
    steps = _obj(bp.get("discovery_step_status"))
    graph = _obj(bp.get("object_dependencies"))
    sections, attention = [], []

    def section(key, title, note):
        sections.append(dict(id=key, title=title, note=note, facts=[]))

    def fact(label, value, *paths, limited=False):
        links = [p for p in dict.fromkeys(paths) if _present(bp, p)]
        sections[-1]["facts"].append(dict(label=label, value=str(value) if value is not None else "Unknown",
                                          limited=value is None or limited, paths=links))
        return links

    def suggest(text, links):
        if links:
            attention.append(dict(section=sections[-1]["id"], text=text, paths=links))

    def listing(label, topic):
        paths, value, limited, complete = _listing(bp, topic)
        display = f"≥{value}" if limited and value is not None else value
        if _obj(bp.get("discovered_inventory")).get(topic):
            paths.append("discovered_inventory." + topic)
        fact(label, display, *paths, limited=limited or not complete)
        return value is None or limited or not complete

    section("platform", "Splunk environment", "Deployment is a classification from the saved platform profile. "
            "Discovery checks the caller’s context and cannot count user accounts.")
    paths, version = platform_evidence(bp)
    version = version.removeprefix("Splunk version ").removesuffix(".")
    version = None if version.startswith("unknown") else version
    fact("Splunk version", version, *paths.split(" · "), limited="unknown" in (version or ""))
    platform_ok = _obj(steps.get("platform_info")).get("status", "ok") == "ok"
    types = {v for v in (overview.get("deployment_type"), profile.get("deployment_type"))
             if v in ("cloud", "enterprise")}
    deployment = types.pop().capitalize() if len(types) == 1 and platform_ok else None
    fact("Deployment", deployment, "environment_profile.deployment_type", "environment_profile.deployment_basis",
         "overview.deployment_type", "discovery_step_status.platform_info")
    fact("Server roles", _platform_roles(overview, profile) if platform_ok else None,
         "overview.server_roles", "environment_profile.server_roles", "discovery_step_status.platform_info")
    listing("Installed apps", "apps")
    fact("User scope", "Caller only" if overview.get("user_scope") == "authenticated_user_context" else None,
         "overview.user_scope", "discovery_step_status.users")

    section("data", "Data inventory", "Hosts, sources, sourcetypes and licensed ingest cover the prior 24 hours. "
            "Retained size sums the available index sizes across all time.")
    index_limited = listing("Indexes", "indexes")
    for key in ("sourcetypes", "hosts", "sources"):
        listing(key.capitalize(), key)
    indexes = _obj(steps.get("indexes"))
    size = overview.get("total_index_size_mb")
    # Companion can add indexes whose sizes were absent from the standard listing.
    size_limited = index_limited or indexes.get("standard_rows", indexes.get("rows")) != indexes.get("rows")
    size_known = (indexes.get("status") == "ok" and type(size) in (int, float) and 0 < size < float("inf"))
    fact("Retained size", ("≥" if size_limited else "") + f"{size:,} MB" if size_known else None,
         "overview.total_index_size_mb", "discovery_step_status.indexes", "overview.truncated.indexes",
         limited=size_limited)
    volume = overview.get("data_volume_24h_mb")
    measured = _complete(_obj(steps.get("license_usage_24h"))) and type(volume) in (int, float) and 0 <= volume < float("inf")
    fact("Licensed ingest", f"{volume:,} MB" if measured else None,
         "overview.data_volume_24h_mb", "discovery_step_status.license_usage_24h")

    section("activity", "Index activity", "These counts describe checked indexes. Event volume and metric points "
            "use different units. A quiet window alone cannot establish an outage.")
    events = activity_breakdown(bp)
    points = metric_points(bp)
    event_paths = ("discovery_metrics.freshness", "discovery_step_status.analytics:recent_index_activity",
                   "finding_ledger", "discovered_inventory.index_types", "discovered_inventory.disabled_indexes")
    bounds = events and events["bounds"]
    typed = events and events["typed"]
    with_events = f"{events['active']} of {events['checked']}" if events else None
    if events and not typed:
        with_events += " names · types unknown"
    links = fact("With events", with_events, *event_paths, limited=not (typed and bounds))
    if typed and bounds:
        quiet = len(events["quiet"])
        fact("Previously populated but quiet", quiet, *event_paths)
        fact("Classified empty", len(events["empty"]), *event_paths)
        if quiet:
            suggest(f"Check expected arrivals for {quiet} previously populated "
                    f"{'index' if quiet == 1 else 'indexes'} with no events in this window.", links)
    fact("With metric points", f"{sum(p > 0 for p in points.values())} of {len(points)}" if points else None,
         "discovery_metrics.metric_activity", "discovery_step_status.analytics:recent_metric_activity",
         "finding_ledger", "discovered_inventory.index_types", "discovered_inventory.disabled_indexes")
    window = None
    if bounds:
        end = datetime.fromtimestamp(bounds[1], timezone.utc)
        window = f"24h ending {end:%Y-%m-%d %H:%M:%S} UTC (exclusive)"
    fact("Search window", window, *event_paths)
    if "analytics:daily_event_trend" in steps:
        daily = _daily_events(bp) if _complete(_obj(steps["analytics:daily_event_trend"])) else None
        fact("Separate daily search", f"{daily:,} events in 7 daily buckets" if daily is not None else None,
             "discovery_step_status.analytics:daily_event_trend", "finding_ledger")

    section("objects", "Knowledge objects", "The standard listing excludes overlapping alert candidates. "
            "Views can include more than dashboards. Dependency inspection can cover different namespaces.")
    listing("Standard listings", "knowledge_objects")
    for kind in ("saved_searches", "views", "macros", "lookups", "data_models"):
        listing(kind.replace("_", " ").capitalize(), kind)

    section("dependencies", "Definition coverage", "App scope counts only fully inspected definitions with an app. "
            "Direct references count distinct literal index names. Static links cannot prove execution.")
    coverage = definition_coverage(bp)
    graph_paths = ("object_dependencies.objects", "object_dependencies.limited")
    incomplete = partial
    for kind in ("views", "saved_searches", "macros"):
        counts = coverage.get(kind)
        limited = partial or not counts or counts["limited"]
        incomplete |= limited
        value = None
        if counts:
            value = (f"{counts['inspected']} of {counts['listed']} inspected · "
                     f"{counts['scoped_inspected']} with app scope")
        links = fact(kind.replace("_", " ").capitalize(), value, *graph_paths,
                     "object_dependencies.sources." + kind, limited=limited)
        if kind == "views" and counts and counts["inspected"] < counts["listed"]:
            suggest("Review views without a fully inspected definition. A missing link cannot rule out a consumer.", links)
    references = _references(graph)
    fact("Direct index references", references if references or not incomplete else None,
         *graph_paths, "object_dependencies.sources", limited=incomplete)

    section("alerts", "Alerts and KV Store", "Alert candidates are saved searches with alert settings. "
            "A schedule alone cannot establish an alert, and configuration cannot prove a firing.")
    candidates = alerts.summary(graph)
    for label, key in (("Alert candidates", "total"), ("Enabled and scheduled", "enabled_scheduled"),
                       ("Disabled", "disabled")):
        links = fact(label, candidates[key] if candidates else None, "object_dependencies.objects",
                     "object_dependencies.sources.alerts", "object_dependencies.sources.saved_searches")
    if candidates and candidates["enabled_scheduled"]:
        suggest("Compare enabled, scheduled alert candidates with execution history before relying on them.", links)
    listing("KV Store collections", "kv_collections")

    section("coverage", "Collection and guidance", "Successful calls can still omit definitions. "
            "The ledger can be sampled. Risks and suggested gaps come from recommendations. "
            "Verify these leads against the underlying records.")
    complete = sum(_complete(_obj(s)) for s in steps.values())
    links = fact("Collection steps", f"{complete} of {len(steps)} without reported limits" if steps else None,
                 "discovery_step_status", limited=complete < len(steps))
    if complete < len(steps):
        suggest("Check incomplete collection steps and row limits before interpreting a missing item.", links)
    ledger = _ledger_counts(bp)
    fact("Ledger entries", f"{ledger[0]} of {ledger[1]} included" if ledger else None,
         "finding_ledger_summary", "finding_ledger", limited=bool(ledger and ledger[0] != ledger[1]))
    categories = _obj(bp.get("classification_map"))
    hints = [name for name in ("Security", "Infrastructure", "Business", "Compliance")
             if nonnegative_count(_obj(categories.get(name)).get("source_count"))]
    if hints:
        fact("Suggested categories", ", ".join(hints), "classification_map")
    for key, stage in (("recommendations", "recommendations"), ("suggested_use_cases", "creative_use_cases")):
        rows = bp.get(key)
        count = len(rows) if isinstance(rows, list) and all(isinstance(r, dict) for r in rows) else None
        status = _obj(_obj(bp.get("llm_status")).get(stage))
        if count is not None and status.get("fallback_used") is True:
            count = f"{count} · local fallback"
        fact(key.replace("_", " ").capitalize(), count, key, "llm_status." + stage)
    for key, label in (("coverage_gaps", "Suggested gaps"), ("risk_register", "Risk entries"),
                       ("recursive_investigations", "Proposed investigations")):
        rows = bp.get(key)
        if isinstance(rows, list) and all(isinstance(r, dict) for r in rows):
            fact(label, len(rows), key, "recommendations" if key != "recursive_investigations" else key)

    return dict(partial=incomplete, sections=sections, attention=attention[:3])
