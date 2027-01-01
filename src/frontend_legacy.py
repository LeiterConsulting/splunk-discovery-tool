"""Legacy frontend template loader shared by runtime and build tooling."""

import json
from functools import lru_cache
from pathlib import Path

from spl_card_policy import BUCKET_SIZES, TRANSFORMS, UNRESOLVED
from discovery.summary_design import CONTRACT


FRONTEND_LEGACY_TEMPLATE_PATH = Path(__file__).with_name("frontend_legacy_template.html")
FOUR = Path(__file__).with_name("discovery_four")


def _four_components() -> str:
    # The static build and the inline fallback must ship the same opt-in UI.
    sources = ("icons.jsx", "surfaces.jsx", "interactions.jsx", "authoring.jsx", "summary.jsx", "briefing.jsx", "environment.jsx", "dependencies.jsx", "changes.jsx", "example.jsx", "live.jsx", "review.jsx", "references.jsx", "chat.jsx", "handoff.jsx", "reader.jsx", "workspace.jsx")
    # Exclude the Node export so esbuild does not wrap the whole legacy application in CommonJS.
    logic = "\n".join((FOUR / filename).read_text(encoding="utf-8").partition("if (typeof module")[0]
                      for filename in ("evidence.js", "reader.js", "reader_gaps.js"))
    body = logic + "\n".join((FOUR / filename).read_text(encoding="utf-8") for filename in sources)
    sample = json.loads((FOUR / "sample.json").read_text(encoding="utf-8"))
    body = body.replace("/* VERIFIED_REPLAY */", json.dumps(sample, allow_nan=False).replace("<", r"\u003c"))
    return "const DiscoveryFour = (() => {\nconst summaryContract=" + json.dumps(CONTRACT) + ";\n" + body + "\nreturn Object.assign(Workspace, {SummaryDesigner, SummaryPurpose, SummaryShare, ReportFinder, SourceRail, QuestionReview, HistoryNotice, PairNotice, readerBundle, RecordCheck, ReaderGaps, readerGaps, readerRevision, readerMatchesResponse, readerRemember, readerCutoff, windowRelation, ConversationTitle, ConversationStart, PreferencesMenu, ThemeChoice, ReportSections, SwitchBar, ScopeSummary, PackageList, ModalFocus, WorkflowNav, DashboardEditor, ConfirmAction, UserDirectory, TokenDirectory, ModuleVersions, I, Mark});\n})();"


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
        "/* DISCOVERY_FOUR_STYLES */", "\n".join((FOUR / name).read_text(encoding="utf-8")
                                                   for name in ("style.css", "surfaces.css", "interactions.css", "authoring.css", "summary.css", "reader.css", "environment.css", "dependencies.css", "changes.css", "example.css"))
    )



def style_auth_page(page: str, *, four: bool) -> str:
    """Keep the same authentication flow for both presentations."""
    if not four:
        return page
    style = (FOUR / "auth.css").read_text(encoding="utf-8")
    preference = """<script>
        let appearance;
        try { appearance = localStorage.getItem('dt4sms_theme_preference'); } catch {}
        if (!['light', 'dark', 'neo'].includes(appearance)) {
            appearance = matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
        }
        document.documentElement.dataset.appearance = appearance;
    </script>"""
    return page.replace("</head>", preference + "<style>" + style + "</style></head>", 1)
