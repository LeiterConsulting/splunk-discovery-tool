"""Run the working UI against synthetic report files in an isolated temporary installation."""

import argparse
import json
import sys
import tempfile
from contextlib import chdir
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
        "overview": {"total_indexes": checked, "description": "Synthetic Discovery 4.0 preview"},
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
        file = f"v2_intelligence_blueprint_{stamp}.json"
        (folder / file).write_text(json.dumps(report), encoding="utf-8")
        manifest.append({"timestamp": stamp, "overview": report["overview"], "report_paths": [file]})
    (folder / "discovery_sessions.json").write_text(json.dumps(manifest[::-1]), encoding="utf-8")


def serve(port):
    import uvicorn
    from fastapi import Request
    from fastapi.responses import JSONResponse, RedirectResponse
    from starlette.middleware.trustedhost import TrustedHostMiddleware

    sys.path.insert(0, str(ROOT / "src"))
    from web_app import app

    app.state.synthetic_preview = True
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    @app.middleware("http")
    async def preview_only(request: Request, call_next):
        path = request.url.path
        if request.method == "GET" and path == "/" and "ui" not in request.query_params:
            return RedirectResponse("/?ui=4")
        if request.method not in {"GET", "HEAD"}:
            allowed = request.method == "POST" and path == "/api/discovery/compare/record"
            if request.method == "POST" and path == "/chat":
                try:
                    data = await request.json()
                except ValueError:
                    data = None
                allowed = isinstance(data, dict) and all(data.get(k) for k in ("report_timestamp", "compare_report_timestamp"))
            if not allowed:
                return JSONResponse({"detail": "The synthetic preview allows saved comparisons only."}, status_code=403)
        return await call_next(request)

    print(f"Discovery 4.0 · synthetic reports · http://127.0.0.1:{port}/?ui=4", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=port, access_log=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8004)
    args = parser.parse_args()
    if args.port == 8003:
        parser.error("Port 8003 is reserved for Discovery 3.x.")
    with tempfile.TemporaryDirectory(prefix="discovery-four-") as directory, chdir(directory):
        seed()
        serve(args.port)
