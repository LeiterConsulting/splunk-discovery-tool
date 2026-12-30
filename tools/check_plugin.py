"""Exercise a real host across four cold boots, with synthetic data and an in-process MCP fixture."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
NAME = "m26_14_advisor"


def boot(stage):
    # Only the parent creates this disposable tree. Never use the real app's config, data or listeners.
    assert Path.cwd().name == "host" and Path("../fixture").read_text() == "synthetic"
    sys.path.insert(0, str(Path("src").resolve()))
    import httpx
    import uvicorn
    import web_app as host

    assert Path(host.__file__).resolve().parent == Path("src").resolve()
    if stage == "install":
        assert host.config_manager.save_mcp_config(
            "Synthetic", "https://fixture.invalid/mcp", "fixture", activate=True
        )
        scope = host._mcp_workspace(host.config_manager.get())
        for n, stamp in enumerate(("20261020_090000", "20261021_090000")):
            filename = f"v2_intelligence_blueprint_{stamp}.json"
            target = host._discovery_scope_output_dir(scope["scope_key"]) / filename
            info = {"total_hosts": 10 + n, "total_indexes": 2}
            steps = {
                k: dict(status="ok", truncated=False, rows_confirmed=True, rows=v)
                for k, v in (("hosts", 10 + n), ("indexes", 2))
            }
            target.write_text(
                json.dumps({"overview": info, "discovery_step_status": steps})
            )
            host.register_discovery_session(
                stamp,
                SimpleNamespace(**info),
                [filename],
                {},
                {},
                [],
                [],
                0,
                discovery_scope=scope,
            )
    elif stage != "reinstall":
        assert not Path("plugins").exists()
        plugin = host.capability_manager.get_capability_state(NAME)
        assert not plugin["package_available"]
        assert plugin["installed"] == plugin["enabled"] == (stage == "remove")

    async def synthetic(_client, request, **_):
        assert str(request.url) == "https://fixture.invalid/mcp"
        msg = json.loads(request.content)
        if msg["method"] == "tools/list":
            result = {
                "tools": [
                    {
                        "name": "splunk_run_query",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                k: {"type": "string"}
                                for k in ("query", "earliest_time", "latest_time")
                            },
                        },
                    }
                ]
            }
        else:
            assert msg["params"]["name"] == "splunk_run_query"
            args = msg["params"]["arguments"]
            if args["query"].startswith("| rest "):
                row = dict(
                    match_count=1,
                    inspected_count=1,
                    checked_count=1,
                    observed_at_epoch=1790000000,
                )
                if "frozenTimePeriodInSecs" in args["query"]:
                    row.update(min_seconds=86400, max_seconds=86400)
            else:
                end = int(args["latest_time"])
                assert end - int(args["earliest_time"]) == 3600
                row = dict(
                    match_count=3,
                    newest_event_epoch=end - 40,
                    observed_at_epoch=end,
                    earliest_epoch=args["earliest_time"],
                    latest_epoch=args["latest_time"],
                )
            result = {
                "structuredContent": {
                    "complete": True,
                    "results": [row],
                    "status_code": 200,
                }
            }
            with Path("../dispatches").open("a") as log:
                print(hashlib.sha256(args["query"].encode()).hexdigest(), file=log)
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": msg["id"], "result": result},
            request=request,
        )

    httpx.AsyncClient.send = synthetic
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        origin = f"http://127.0.0.1:{sock.getsockname()[1]}"
        server = uvicorn.Server(uvicorn.Config(host.app, log_level="warning"))
        import asyncio

        async def run():
            app = asyncio.create_task(server.serve(sockets=[sock]))
            try:
                while not server.started:
                    if app.done():
                        raise RuntimeError("The temporary application failed to start")
                    await asyncio.sleep(0.05)
                await asyncio.to_thread(
                    subprocess.run,
                    [
                        "node",
                        str(ROOT / "tools/test_plugin_browser.mjs"),
                        origin,
                        stage,
                    ],
                    cwd=ROOT,
                    check=True,
                    timeout=90,
                )
            finally:
                # Playwright can exit before the server receives connection_lost
                # on Windows. Let the peer's close handshake finish so Uvicorn
                # doesn't send a second close frame during fixture shutdown.
                loop = asyncio.get_running_loop()
                deadline = loop.time() + 5
                while server.server_state.connections and loop.time() < deadline:
                    await asyncio.sleep(0.05)
                server.should_exit = True
                await app

        asyncio.run(run())


def main():
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        (folder / "fixture").write_text("synthetic")
        home = folder / "host"
        shutil.copytree(
            ROOT / "src",
            home / "src",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        media = home / "plugins"
        shutil.copytree(ROOT / "plugins", media)
        file = home / ".discovery-plugins" / f"{NAME}.json"
        package = (media / NAME / "plugin.json").read_bytes()
        assert not (home / "src/discovery/m26_14_advisor.py").exists()
        assert b"m26_14_advisor" not in (home / "src/static/app.js").read_bytes()
        for stage in ("install", "remove", "absent", "reinstall"):
            if stage == "remove":
                media.rename(folder / "offline-media")
            if stage == "reinstall":
                (folder / "offline-media").rename(media)
            subprocess.run(
                [sys.executable, "-B", str(Path(__file__).resolve()), stage],
                cwd=home,
                check=True,
                env=dict(os.environ, ANONYMIZED_TELEMETRY="False", PYTHONPATH=""),
            )
            if stage in ("install", "reinstall"):
                assert file.read_bytes() == package
            else:
                assert not file.exists()
            current = {
                f.name: hashlib.sha256(f.read_bytes()).hexdigest()
                for f in (home / "output").rglob("v2_intelligence_blueprint_*.json")
            }
            if stage == "install":
                reports = current
            assert len(current) == 2 and reports == current
            print(stage, "passed", flush=True)
        expected = [
            hashlib.sha256(p["query"].encode()).hexdigest()
            for p in json.loads(package)["packs"]
        ]
        assert len(set(expected)) == 8
        assert (folder / "dispatches").read_text().splitlines() == (expected + expected[-1:]) * 2
        print(
            "Four cold boots, two unchanged reports, eight exact searches before and after reinstall."
        )


if __name__ == "__main__":
    if len(sys.argv) == 1:
        main()
    elif sys.argv[1] in ("install", "remove", "absent", "reinstall"):
        boot(sys.argv[1])
