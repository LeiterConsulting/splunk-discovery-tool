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


def _studio(doc):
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
        elif kind != "ds.test":
            # In particular, SPL2 is not SPL. Don't infer edges from unsupported syntax.
            yield None


def _saved(name):
    if isinstance(name, str) and re.fullmatch(r"[\w. :/-]{1,160}", name):
        return '| savedsearch "' + name + '"'
    return None


def _view(text):
    if text.lstrip().startswith("{"):
        yield from _studio(json.loads(text))
        return
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.I):
        raise ValueError("Unsupported XML declaration")
    root = ElementTree.fromstring(text)
    if root.tag == "view" and not (root.text or "").strip() and all(
        child.tag == "label" and not len(child) and not (child.tail or "").strip() for child in root
    ):
        # A view shell can load a custom page. There is no static definition here.
        return
    if root.tag not in ("dashboard", "form", "query", "search"):
        # Custom views may build searches at runtime.
        yield None
        return
    for position, node in enumerate(root.iter(), 1):
        if position > MAX_ELEMENTS:
            raise OverflowError
        if node.tag in ("query", "searchString", "searchPostProcess"):
            yield node.text if not len(node) else None
        elif node.tag == "definition":
            yield from _studio(json.loads(node.text))
        elif node.tag == "search" and "ref" in node.attrib:
            yield _saved(node.get("ref"))
        elif node.tag == "searchName":
            yield _saved(node.text)
        elif node.tag == "panel" and "ref" in node.attrib:
            yield None


def _model(text):
    for obj in json.loads(text)["objects"]:
        if obj.get("baseSearch"):
            yield obj["baseSearch"]
        for constraint in obj.get("constraints", []):
            if constraint.get("search"):
                yield constraint["search"]


def _queries(kind, data):
    for key in ("search", "qualifiedSearch", "definition", "query"):
        if data.get(key):
            yield data[key]
    if kind == "views":
        text = data.get("eai:data") or data.get("xml")
        if text:
            if len(text) > MAX_VIEW or len(text.encode("utf-8")) > MAX_VIEW:
                raise OverflowError
            yield from _view(text)
    elif kind == "data_models" and data.get("description"):
        if len(data["description"]) > MAX_MODEL:
            raise OverflowError
        yield from _model(data["description"])


def project(kind, data):
    """Return literal identifiers only. Never run, store or forward the source query."""
    refs = set()
    inspected = partial = limited = False
    remaining = MAX_SEARCH_TEXT
    try:
        for position, query in enumerate(_queries(kind, data), 1):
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
        partial = True
    state = "limited" if limited else "partial" if partial else "inspected" if inspected else "unavailable"
    return state, sorted(refs)
