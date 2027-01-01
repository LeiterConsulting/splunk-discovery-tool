"""Run the working UI against synthetic report files in an isolated temporary installation."""

import argparse
import json
import os
import sys
import tempfile
from contextlib import chdir
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def blueprint(checked, edge, typed=False):
    active = {f"service_{n:02}": n * 173 for n in range(1, 16)}
    if edge:
        active["edge_proxy"] = edge
    silent = [f"archive_{n:03}" for n in range(1, checked - 15)]
    if not edge:
        silent.append("edge_proxy")
    bounds = {"earliest_time": "1759363200", "latest_time": "1759449600"} if typed else {}
    freshness = {"checked_indexes": checked, "active_indexes": len(active), "status": "measured",
                 "stale_indexes": silent, "empty_indexes": [], **bounds}
    sample = {"recent_event_counts": active, "checked_indexes": checked,
              "indexes_without_recent_events": silent, "stale_indexes": silent, **bounds}
    status = {"status": "ok", "truncated": False}
    return {
        "overview": {"total_indexes": checked, "description": "Synthetic Discovery 4.1 preview"},
        "discovered_inventory": {"index_types": dict.fromkeys([*silent, *active], "event")} if typed else {},
        "discovery_metrics": {"freshness": freshness},
        "discovery_step_status": {"indexes": status, "analytics:recent_index_activity": status},
        "object_dependencies": {"limited": False, "objects": [
            {"app": "operations", "kind": "saved_searches", "name": "Edge request rate",
             "inspected": True, "disabled": False, "refs": [["index", "edge_proxy"]]},
            {"app": "operations", "kind": "views", "name": "Service overview",
             "inspected": True, "disabled": False, "refs": [["saved_searches", "Edge request rate"]]},
            {"app": "operations", "kind": "alerts", "name": "Traffic below baseline",
             "inspected": True, "disabled": False, "refs": [["index", "edge_proxy"]]},
            {"app": "operations", "kind": "views", "name": "Uninspected view",
             "inspected": False, "disabled": False, "refs": []},
        ]} if not typed else None,
        "finding_ledger": [{"title": "Synthetic index activity", "data": {
            "analytics_id": "recent_index_activity", "data": sample}}],
        "recommendations": [{"title": "Verify edge_proxy", "description": "Review the reported activity window."}],
    }


def seed():
    folder = Path("output")
    folder.mkdir()
    manifest = []
    for stamp, total, edge, typed in [
        ("20251003_090000", 62, 0, True),
        ("20261003_090000", 62, 851, False),
        ("20261024_090000", 169, None, False),
    ]:
        report = blueprint(total, edge, typed)
        # Match the real workbench contract without inventing missing activity bounds or index types.
        report["generated_at"] = datetime.strptime(stamp, "%Y%m%d_%H%M%S").isoformat() + "Z"
        file = f"v2_intelligence_blueprint_{stamp}.json"
        (folder / file).write_text(json.dumps(report), encoding="utf-8")
        paths = [file]
        if stamp == "20261024_090000":
            summary = {
                "schema_version": "2", "timestamp": stamp, "trend_signals": {},
                "risk_register": [], "recursive_investigations": [], "admin_tasks": [],
                "ai_summary": "## Executive Summary\nSynthetic example · 15 of 169 checked indexes reported events. [1] "
                              "The activity check did not record an event count for edge_proxy. [2]\n\n"
                              "This count measures index membership. [1]\n\n"
                              "## Next Check\n\nCompare the same indexes across runs before drawing conclusions about volume. [1] [2]",
                "summary_records": [{"title": "Activity", "text": "15 of 169 checked names had events.",
                                     "paths": [["discovery_metrics", "freshness"]]},
                                    {"title": "Missing event count",
                                     "text": "The stale list includes edge_proxy. Its event count is absent from "
                                             "the saved counts. That leaves the count unknown.",
                                     "paths": [["finding_ledger", 0, "data"]]}],
                "coverage_gaps": [{"gap": "Exact historical search times and index types are unavailable."}],
            }
            paths.append(f"v2_ai_summary_{stamp}.json")
            (folder / paths[-1]).write_text(json.dumps(summary), encoding="utf-8")
        manifest.append({"timestamp": stamp, "overview": report["overview"], "report_paths": paths})
    (folder / "discovery_sessions.json").write_text(json.dumps(manifest[::-1]), encoding="utf-8")


def preview_journal(directory):
    from cryptography.fernet import Fernet

    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = directory / "reviews.key"
    if not key.exists():
        if (directory / "reviews.sqlite3").exists():
            raise RuntimeError("The preview decision journal needs its original key.")
        with os.fdopen(os.open(key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as handle:
            handle.write(Fernet.generate_key())
    return directory / "reviews.sqlite3", Fernet(key.read_bytes())


def serve(port, journal_dir):
    import uvicorn
    from fastapi import Request
    from fastapi.responses import JSONResponse, RedirectResponse
    from starlette.middleware.trustedhost import TrustedHostMiddleware

    sys.path.insert(0, str(ROOT / "src"))
    from web_app import _load_cached_summary_if_available, app

    app.state.synthetic_preview = True
    app.state.preview_journal = preview_journal(journal_dir)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    @app.middleware("http")
    async def preview_only(request: Request, call_next):
        path = request.url.path
        if request.method == "GET" and path == "/" and "ui" not in request.query_params:
            return RedirectResponse("/?ui=4")
        if request.method not in {"GET", "HEAD"}:
            allowed = request.method == "POST" and path in {
                "/api/discovery/compare/record", "/api/discovery/decisions/history",
                "/api/discovery/decisions/save", "/api/chat/settings", "/api/chat/settings/reset",
                "/api/incognito/export", "/api/incognito/preview", "/api/incognito/preference",
            }
            if path == "/api/chat/goals" or path.startswith("/api/chat/goals/"):
                allowed = request.method in {"POST", "PUT", "PATCH", "DELETE"}
            if request.method == "POST" and path in {"/chat", "/chat/stream", "/summarize-session"}:
                try:
                    data = await request.json()
                except ValueError:
                    data = None
                if path == "/summarize-session":
                    if isinstance(data, dict) and data.get("timestamp") == "20261024_090000":
                        cached = _load_cached_summary_if_available(
                            data["timestamp"], mark_from_cache=True, completion_message="Synthetic example."
                        )
                        if cached:
                            return JSONResponse(cached, headers={"Cache-Control": "no-store"})
                else:
                    allowed = isinstance(data, dict) and bool(data.get("report_timestamp"))
            if not allowed:
                return JSONResponse({"detail": "Choose a saved report in this preview. Live tools and providers are off."}, status_code=403)
        return await call_next(request)

    print(f"Discovery 4.1 · synthetic reports · http://127.0.0.1:{port}/?ui=4", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=port, access_log=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8004)
    parser.add_argument("--ephemeral", action="store_true", help="Discard the preview journal at shutdown.")
    args = parser.parse_args()
    if args.port == 8003:
        parser.error("Port 8003 is reserved for Discovery 3.x.")
    with tempfile.TemporaryDirectory(prefix="discovery-four-") as directory, chdir(directory):
        sys.path.insert(0, str(ROOT / "src"))
        from config_manager import ConfigManager
        ConfigManager()  # Initialize the empty runtime before adding synthetic evidence.
        seed()
        store = Path(directory) if args.ephemeral else Path.home() / ".local/share/discovery-four-preview" / str(args.port)
        serve(args.port, store)
