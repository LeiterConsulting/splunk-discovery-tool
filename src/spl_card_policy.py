"""SPL card syntax shared by the server and offline frontend build. No runtime imports."""

# Only local transformations of an explicitly scoped event search.
TRANSFORMS = frozenset("""
    stats timechart chart top rare sort head tail dedup fields table rename eval
    where search bin bucket fillnull eventstats streamstats convert rex regex
    addtotals addcoltotals rangemap reverse delta untable xyseries trendline
""".split())

# Keep bucket paths, peer names, IDs and raw bucket rows out of cards. Allow
# just a size aggregate per index, optionally sorted and limited. Capture the
# selector for the UI. The separate inventory action covers all visible indexes.
BUCKET_SIZES = (
    r"\|\s*dbinspect\s+index\s*=\s*(\*|[a-z0-9_][a-z0-9_.-]{0,119}\*?)\s*"
    r"\|\s*stats\s+(sum\(\s*sizeOnDiskMB\s*\))(?:\s+as\s+((?!index\b)[a-z][a-z0-9_]{0,63}))?\s+by\s+index"
    r"(?:\s*\|\s*sort\s+(?:[0-9]{1,5}\s+)?[+-]?\s*(?:[a-z][a-z0-9_]{0,63}|sum\(sizeOnDiskMB\)))?"
    r"(?:\s*\|\s*head\s+[1-9][0-9]{0,3})?"
)

UNRESOLVED = r"[`\[\]$\x00-\x08\x0b-\x1f]|\b(?:YOUR_EVENT_INDEX|YOUR_INDEX|INDEX_\d+)\b|<[^ >]+>"
