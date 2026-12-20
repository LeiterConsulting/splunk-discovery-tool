"""Bounded static dependency extraction shared with the optional Splunk app.

Keep this file standard-library only. The Companion package includes this exact file.
"""
import json
import re
from xml.etree import ElementTree

MAX_VIEW = 524288
MAX_ELEMENTS = 8192
MAX_SEARCHES = 512
MAX_SEARCH_TEXT = 262144
MAX_QUERY = 32768
MAX_MODEL = 524288
MAX_REFS = 64
PAGE_SIZE = 100
MAX_ROWS = 1000
DEPENDENCY_KINDS = ("views", "macros", "data_models")
COMPARISON_KINDS = (*DEPENDENCY_KINDS, "saved_searches", "lookups", "alerts")
VIEW_REASONS = {
    "view_shell": "View shell without a static search",
    "no_search": "No static search in this definition",
    "missing_sources": "Studio source map missing",
    "spl2": "SPL2 source unsupported",
    "source_type": "Unsupported data source",
    "shared_panel": "Shared panel could not be verified",
    "custom_view": "Custom view format",
    "query": "Empty or unsupported query",
    "invalid": "Unreadable definition",
    "limit": "Inspection limit",
    "missing": "Definition unavailable",
}
TOOL = "discovery_companion_lab_get_object_dependencies"

# Skip quoted prose, comments and negated or derived values. Deliberately
# narrower than SPL, including when embedded in dashboard definitions.
TOKEN = re.compile(
    r'(?P<skip>```.*?```|"(?:[^"\\]|\\.)*"|\bNOT\s+\([^)]*\))'
    r'|\b(?P<neg>NOT\s+)?(?P<field>index|sourcetype|source|host)\s*=\s*(?P<value>"[^"]*"|[^\s|,\])<>]+)'
    r'|`(?P<macro>[\w.:-]+)(?:\((?P<args>[^`]*)\))?`'
    r'|\|\s*(?P<op>savedsearch|inputlookup|lookup|datamodel)\s+(?P<target>"[^"]+"|[\w.:-]+)',
    re.I | re.S,
)
KINDS = {"savedsearch": "saved_searches", "inputlookup": "lookups", "lookup": "lookups", "datamodel": "data_models"}


def references(text):
    for match in TOKEN.finditer(text):
        if match["field"] and not match["neg"]:
            clause = text[text.rfind("|", 0, match.start()) + 1:match.start()].lstrip()
            if re.match(r"(?:eval|rename|rex|fieldformat|where|stats)\b", clause, re.I):
                continue
            value = match["value"].strip('"')
            yield (match["field"].lower(), value) if re.fullmatch(r"[\w.:/@-]{1,160}", value) else ("unknown", "dynamic scope")
        elif match["macro"]:
            # Splunk overloads macros by argument count. Don't guess when a
            # quoted comma, nested expression or incomplete argument is present.
            name, args = match["macro"], match["args"]
            if args and args.strip():
                fields = args.split(",")
                if not all(re.fullmatch(r"[\w.$:/@-]+", s.strip()) for s in fields):
                    yield "unknown", "dynamic scope"
                    continue
                name += f"({len(fields)})"
            yield ("macros", name) if len(name) <= 160 else ("unknown", "dynamic scope")
        elif match["op"]:
            name = match["target"].strip('"')
            if name.isprintable() and name.strip() and len(name) <= 160 and "$" not in name:
                yield KINDS[match["op"].lower()], name
            else:
                yield "unknown", "dynamic scope"


def _spl2_query(text):
    """Recognize only a complete SPL1 literal or a self-contained row generator."""
    if not isinstance(text, str):
        return None
    if len(text) > MAX_QUERY:
        raise OverflowError
    wrapper = re.fullmatch(r'\s*spl1\s+(".*")\s*', text, re.I | re.S)
    if wrapper:
        try:
            inner = json.loads(wrapper[1])
        except ValueError:
            return None
        if inner.strip() and not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff]", inner):
            return inner
    # No external source. Do not accept arbitrary commands after makeresults.
    if re.fullmatch(r"\s*\|\s*makeresults(?:\s+count\s*=\s*[0-9]+)?"
                    r"(?:\s*\|\s*stats\s+count\(\)(?:\s+as\s+[a-z_]\w*)?)?\s*", text, re.I):
        return text
    return None


def _studio(doc, reasons):
    if "dataSources" not in doc:
        # Older Studio exports store inline SPL on each visualization. Do
        # not walk arbitrary JSON, event handlers, labels or option strings.
        charts = doc.get("visualizations")
        if doc.get("type") != "studio" or not isinstance(charts, list) or not charts:
            reasons.append("missing_sources")
            yield None
            return
        if len(charts) > MAX_SEARCHES:
            raise OverflowError
        for chart in charts:
            text = chart.get("search")
            yield text if isinstance(text, str) and re.match(r"\s*(?:search\s+|\|)", text, re.I) else None
        return
    sources = doc["dataSources"]
    if len(sources) > MAX_SEARCHES:
        raise OverflowError
    for source in sources.values():
        options = source.get("options", {})
        kind = source.get("type")
        if kind in ("ds.search", "ds.chain"):
            yield options.get("query")
        elif kind == "ds.savedSearch":
            yield _saved(options.get("ref") or options.get("savedSearch"))
        elif kind == "ds.spl2":
            query = _spl2_query(options.get("query"))
            if query is None:
                reasons.append("spl2")
            yield query
        elif kind != "ds.test":
            reasons.append("source_type")
            yield None


def _saved(name):
    if isinstance(name, str) and re.fullmatch(r"[\w. :/-]{1,160}", name):
        return '| savedsearch "' + name + '"'
    return None


def _view(text, reasons, budget, panel=None, *, shared=False):
    budget["bytes"] -= len(text.encode("utf-8"))
    if budget["bytes"] < 0:
        raise OverflowError
    if not shared and text.lstrip().startswith("{"):
        yield from _studio(json.loads(text), reasons)
        return
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.I):
        raise ValueError("Unsupported XML declaration")
    root = ElementTree.fromstring(text)
    if shared and root.tag != "panel":
        reasons.append("shared_panel")
        yield None
        return
    if root.tag == "view" and not (root.text or "").strip() and all(
        child.tag == "label" and not len(child) and not (child.tail or "").strip() for child in root
    ):
        reasons.append("view_shell")
        return
    if not shared and root.tag not in ("dashboard", "form", "query", "search"):
        reasons.append("custom_view")
        yield None
        return
    for node in root.iter():
        budget["elements"] -= 1
        if budget["elements"] < 0:
            raise OverflowError
        if node.tag in ("query", "searchString", "searchPostProcess"):
            # Classic searchString permits nested time bounds. Never join
            # text across arbitrary tags or treat the bounds as SPL.
            bounds = node.tag == "searchString" and all(
                ch.tag in ("earliest", "latest") and not len(ch) and not (ch.tail or "").strip() for ch in node)
            yield node.text if not len(node) or bounds else None
        elif node.tag == "definition":
            yield from _studio(json.loads(node.text), reasons)
        elif node.tag == "search" and "ref" in node.attrib:
            yield _saved(node.get("ref"))
        elif node.tag == "searchName":
            yield _saved(node.text)
        elif node.tag == "panel" and "ref" in node.attrib:
            xml = panel(node.get("ref"), node.get("app")) if panel and not shared else None
            if xml:
                yield from _view(xml, reasons, budget, shared=True)
            else:
                reasons.append("shared_panel")
                yield None


def _model(text):
    for obj in json.loads(text)["objects"]:
        if obj.get("baseSearch"):
            yield obj["baseSearch"]
        for constraint in obj.get("constraints", []):
            if constraint.get("search"):
                yield constraint["search"]


def _queries(kind, data, reasons, panel):
    if kind == "saved_searches":
        if data.get("search"):
            yield data["search"]
        return
    for key in ("search", "qualifiedSearch", "definition", "query"):
        if data.get(key):
            yield data[key]
    if kind == "views":
        text = data.get("eai:data") or data.get("xml")
        if text:
            if len(text) > MAX_VIEW:
                raise OverflowError
            yield from _view(text, reasons, {"bytes": MAX_VIEW, "elements": MAX_ELEMENTS}, panel)
        else:
            reasons.append("missing")
    elif kind == "data_models" and data.get("description"):
        if len(data["description"]) > MAX_MODEL:
            raise OverflowError
        yield from _model(data["description"])


def project_detail(kind, data, panel=None):
    """Return literal identifiers only. Never run, store or forward the source query."""
    refs, reasons = set(), []
    inspected = partial = limited = False
    remaining = MAX_SEARCH_TEXT
    try:
        for position, query in enumerate(_queries(kind, data, reasons, panel), 1):
            if position > MAX_SEARCHES:
                raise OverflowError
            if not isinstance(query, str) or not query.strip():
                partial = True
                continue
            if len(query) > MAX_QUERY:
                limited = True
                continue
            remaining -= len(query)
            if remaining < 0:
                raise OverflowError
            inspected = True
            for ref in references(query):
                if len(refs) >= MAX_REFS and ref not in refs:
                    raise OverflowError
                refs.add(ref)
    except OverflowError:
        limited = True
    except (ValueError, KeyError, TypeError, AttributeError, ElementTree.ParseError, RecursionError):
        reasons.append("invalid")
        partial = True
    state = "limited" if limited else "partial" if partial else "inspected" if inspected else "unavailable"
    reason = "limit" if limited else reasons[0] if reasons else "query" if partial else "no_search"
    return state, sorted(refs), None if state == "inspected" else reason


def project(kind, data):
    return project_detail(kind, data)[:2]
