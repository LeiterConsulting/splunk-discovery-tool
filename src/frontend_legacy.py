"""Legacy frontend template loader shared by runtime and build tooling."""

import json
from functools import lru_cache
from pathlib import Path

from spl_card_policy import BUCKET_SIZES, TRANSFORMS, UNRESOLVED


FRONTEND_LEGACY_TEMPLATE_PATH = Path(__file__).with_name("frontend_legacy_template.html")


@lru_cache(maxsize=1)
def get_frontend_html() -> str:
    """Return the extracted legacy frontend HTML fallback."""
    rules = json.dumps({"buckets": BUCKET_SIZES, "transforms": sorted(TRANSFORMS), "unresolved": UNRESOLVED})
    cards = Path(__file__).with_name("spl_cards.jsx").read_text(encoding="utf-8")
    return FRONTEND_LEGACY_TEMPLATE_PATH.read_text(encoding="utf-8").replace(
        "/* SPL_CARD_COMPONENTS */", cards.replace("/* SPL_CARD_RULES */", rules)
    ).replace(
        "/* REPORT_COMPARISON */", Path(__file__).with_name("report_comparison.jsx").read_text(encoding="utf-8")
    ).replace(
        "/* WORKBENCH_COMPONENTS */", Path(__file__).with_name("workbench.jsx").read_text(encoding="utf-8")
    )
