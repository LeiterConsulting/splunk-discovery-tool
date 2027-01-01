"""Project a report-local, directed dependency graph. No network access or raw definitions."""
from collections import defaultdict, deque

from discovery_dependencies import MAX_REFS, MAX_ROWS, VIEW_REASONS
from workbench.environment import MAX_OBJECTS, MAX_REFERENCES

from .briefing_apps import _inspection, _obj, _text
from .companion_objects import REF_TYPES, _digest, application_name
from .dependency_inventory import inventory, valid_alerts

KINDS = ("views", "saved_searches", "macros", "alerts")
MAX_HOPS = 5
MAX_PATHS = 1200


def _project(graph):
    """Keep unverified listings visible. Only join objects from compatible receipts."""
    rows = graph.get("objects")
    if not isinstance(rows, list) or len(rows) > MAX_OBJECTS:
        return {}, [], list(KINDS), True
    catalogs = {kind: inventory(graph, kind) for kind in KINDS}
    searches = catalogs["saved_searches"]
    if not valid_alerts(graph, catalogs["alerts"], searches):
        catalogs["alerts"] = None
    unavailable = [k for k in KINDS if not catalogs[k]]
    nodes, ids, aliases = {}, {}, {}
    names = defaultdict(list)
    limited = bool(unavailable)
    for i, row in enumerate(rows):
        kind = _obj(row).get("kind")
        if kind not in KINDS:
            continue
        name = _text(row.get("name"), 200)
        app = application_name(row)
        if not name or app in (None, "(unassigned)"):
            limited = True
            continue
        gaps = []
        state = _inspection(row)
        if not catalogs[kind]:
            gaps.append("Object identities or collection coverage could not be verified.")
        elif kind == "saved_searches":
            key = row["object_id"]
            ids[key] = i
            aliases[_digest([searches[0], "alerts", key])] = i
        if kind == "alerts":
            state = "metadata"
            if not catalogs[kind]:
                gaps.append("Alert classification and parent search need verification.")
        elif state != "full":
            reason = _text(row.get("reason"))
            gaps.append(VIEW_REASONS[reason] if kind == "views" and reason in VIEW_REASONS else
                        "Only part of this definition was inspected." if state == "partial" else
                        "Full definition inspection could not be confirmed.")
        nodes[i] = dict(id=i, path=f"object_dependencies.objects[{i}]", kind=kind, app=app, name=name,
                        inspection=state, gaps=gaps, disabled=row.get("disabled") if type(row.get("disabled")) is bool else None)
        names[app, kind, name].append(i)

    edges = []
    budget = MAX_REFERENCES
    for i, item in nodes.items():
        kind, gaps, row = item["kind"], item["gaps"], rows[i]
        if not catalogs[kind]:
            continue
        if kind == "alerts":
            # Settings describe the same saved search. Do not traverse its copied SPL twice.
            edges.append(dict(source=i, target=aliases[row["object_id"]], relation="alert"))
            continue
        refs = row.get("refs")
        if (not isinstance(refs, list) or len(refs) > min(MAX_REFS, budget) or
                any(not isinstance(r, list) or len(r) != 2 or not _text(r[0]) or
                    r[0] not in REF_TYPES or not _text(r[1]) for r in refs)):
            gaps.append("The reference list is invalid or exceeds the inspection limit.")
            limited = True
            continue
        budget -= len(refs)
        if refs and item["inspection"] == "unknown":
            continue
        for target_kind, name in dict.fromkeys(map(tuple, refs)):
            if target_kind == "unknown":
                gaps.append("A dynamic reference cannot be resolved from this report.")
                continue
            if target_kind not in ("saved_searches", "macros"):
                continue
            subject = ("Macro" if target_kind == "macros" else "Saved search") + " · " + name
            if not catalogs[target_kind] or catalogs[target_kind][0] != catalogs[kind][0]:
                gaps.append(subject + " · Target inventory or caller scope is unverified.")
                continue
            if target_kind == "saved_searches" and kind == "views":
                binding = _text(_obj(row.get("bindings")).get(name))
                target = ids.get(binding)
                if target is None or nodes[target]["name"] != name:
                    why = {"ambiguous": "Multiple visible matches.", "not_visible": "Not visible to this caller."}
                    gaps.append(subject + " · " + why.get(binding, "No verified saved binding."))
                    continue
                relation = "binding"
            else:
                matches = names[item["app"], target_kind, name]
                if len(matches) != 1:
                    gaps.append(subject + (" · Multiple local matches." if matches else " · No unique local target."))
                    continue
                target, relation = matches[0], "name"
            if target == i:
                gaps.append(subject + " · Self-reference. Trace stops here.")
                continue
            edges.append(dict(source=i, target=target, relation=relation))
    return nodes, edges, unavailable, limited


def _paths(nodes, edges, app, node):
    """Direct app links or one shortest path per endpoint in each direction for a selected object."""
    paths, stops = [], set()
    adjacent = {"incoming": defaultdict(list), "outgoing": defaultdict(list)}
    for edge in edges:
        a, b, relation = edge["source"], edge["target"], edge["relation"]
        if app is not None:
            left, right = nodes[a]["app"] == app, nodes[b]["app"] == app
            if left or right:
                direction = "internal" if left and right else "incoming" if right else "outgoing"
                if len(paths) == MAX_PATHS:
                    stops.add("limit")
                    break
                paths.append(dict(direction=direction, nodes=[a, b], relations=[relation]))
        else:
            adjacent["outgoing"][a].append((b, relation))
            adjacent["incoming"][b].append((a, relation))
    if node is None:
        return paths, stops
    for direction, links in adjacent.items():
        incoming = direction == "incoming"
        seen = {node}
        queue = deque([([node], [])])
        while queue:
            chain, relations = queue.popleft()
            pos = chain[0] if incoming else chain[-1]
            for neighbor, relation in links[pos]:
                if neighbor in chain:
                    stops.add("cycle")
                    continue
                cross = nodes[pos]["app"] != nodes[neighbor]["app"]
                # A cross-app binding identifies one search, not the app context
                # where a nested macro will resolve. Apply the same boundary in reverse.
                if cross and relations:
                    stops.add("scope")
                    continue
                if neighbor in seen:
                    continue
                if len(relations) == MAX_HOPS:
                    stops.add("depth")
                    continue
                if len(paths) == MAX_PATHS:
                    stops.add("limit")
                    return paths, stops
                seen.add(neighbor)
                ids = [neighbor] + chain if incoming else chain + [neighbor]
                types = [relation] + relations if incoming else relations + [relation]
                paths.append(dict(direction=direction, nodes=ids, relations=types))
                if not cross:
                    queue.append((ids, types))
                elif links[neighbor]:
                    stops.add("scope")
    return paths, stops


def dependency_trace(bp, *, app=None, node=None):
    """Offsets are only meaningful in the exact authorized blueprint revision."""
    if (app is None) == (node is None):
        raise ValueError
    graph = _obj(bp.get("object_dependencies"))
    nodes, edges, unavailable, limited = _project(graph)
    if app is not None:
        items = _obj(_obj(bp.get("environment_profile")).get("installed_apps")).get("items")
        listings = items[:MAX_ROWS] if isinstance(items, list) else []
        rows = graph.get("objects")
        records = rows if isinstance(rows, list) and len(rows) <= MAX_OBJECTS else []
        if (not _text(app, 160) or app == "(unassigned)" or
                not (any(_obj(o).get("name") == app for o in listings) or
                     any(application_name(_obj(o)) == app for o in records))):
            raise ValueError
    elif type(node) is not int or node not in nodes:
        raise ValueError
    paths, stops = _paths(nodes, edges, app, node)
    return dict(app=app, node=node, nodes=list(nodes.values()), edges=edges, paths=paths, unavailable=unavailable,
                stops=sorted(stops), limited=limited or bool(stops), max_hops=MAX_HOPS, max_paths=MAX_PATHS)
