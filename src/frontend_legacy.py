"""Legacy frontend template loader shared by runtime and build tooling."""

import json
from functools import lru_cache
from pathlib import Path

from spl_card_policy import BUCKET_SIZES, TRANSFORMS, UNRESOLVED


FRONTEND_LEGACY_TEMPLATE_PATH = Path(__file__).with_name("frontend_legacy_template.html")
FOUR = Path(__file__).with_name("discovery_four")


def _four_components() -> str:
    # The static build and the inline fallback must ship the same opt-in UI.
    sources = ("icons.jsx", "briefing.jsx", "live.jsx", "review.jsx", "references.jsx", "chat.jsx", "workspace.jsx")
    # Exclude the Node export so esbuild does not wrap the whole legacy application in CommonJS.
    logic = (FOUR / "evidence.js").read_text(encoding="utf-8").partition("if (typeof module")[0]
    body = logic + "\n".join((FOUR / filename).read_text(encoding="utf-8") for filename in sources)
    return "const DiscoveryFour = (() => {\n" + body + "\nreturn Object.assign(Workspace, {ReportFinder});\n})();"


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
    ).replace("/* DISCOVERY_FOUR_COMPONENTS */", _four_components()).replace(
        "/* DISCOVERY_FOUR_STYLES */", (FOUR / "style.css").read_text(encoding="utf-8")
    )
