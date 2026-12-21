"""Verify the synthetic UI, conflicts and durable decisions without writing to the user's journal."""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def preview(env, port):
    child = subprocess.Popen([sys.executable, "tools/preview_four.py", "--port", str(port)], cwd=ROOT, env=env)
    try:
        url = f"http://127.0.0.1:{port}"
        for _ in range(150):
            if child.poll() is not None:
                raise RuntimeError("Isolated preview exited")
            try:
                with urlopen(url + "/connection-info", timeout=2) as data:
                    info = json.load(data)
                break
            except OSError:
                time.sleep(.1)
        else:
            raise RuntimeError("Isolated startup timed out")
        assert info["synthetic_preview"] and not info["mcp"]["configured"] and not info["llm"]["configured"]
        yield url, info["workspace"]["scope_key"]
    finally:
        child.terminate()
        child.wait(timeout=20)


def main():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    with tempfile.TemporaryDirectory() as home:
        env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP") if k in os.environ}
        env.update(HOME=home, USERPROFILE=home, PYTHONDONTWRITEBYTECODE="1")
        with preview(env, port):
            subprocess.run(["node", "tools/test_four_browser.mjs"], cwd=ROOT, check=True,
                           env=dict(os.environ, PREVIEW_PORT=str(port), FOUR_TEST_SAVES="1"))
        with preview(env, port) as (url, workspace):
            req = Request(url + "/api/discovery/decisions/history",
                          headers={"Content-Type": "application/json", "X-Discovery-Workspace": workspace},
                          data=json.dumps({"earlier": "20261003_090000", "later": "20261024_090000",
                                           "index": "edge_proxy"}).encode())
            with urlopen(req, timeout=10) as response:
                data = json.load(response)
            assert data["workspace"] == workspace
            entries = data["entries"]
            assert [row["revision"] for row in entries] == [3, 2, 1]
            assert entries[0]["note"] == "Inspect original boundaries."
            assert entries[1]["note"] == "Recheck permissions."
            assert entries[0]["ratings"] == ["Supported", "Incomplete"]
            assert entries[0]["evidence"] == data["evidence"]
            print("Independent process recovered all three decision revisions with matching evidence.")


if __name__ == "__main__":
    main()
