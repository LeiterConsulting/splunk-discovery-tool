"""Qualify committed HEAD against the original 3.9.0 tag using private synthetic data.

Run python -B tools/check_upgrade_40.py with Discovery and Chroma installed.
Every code switch uses a stopped runtime, a clean checkout and a fresh interpreter.
Neither the caller's Discovery directory nor any real MCP or model is used.
"""

import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace

from check_upgrade_history import check_history
from preview_four import blueprint

ROOT = Path(__file__).resolve().parents[1]
RELEASE = "bdc46bdd6495ccade310cccea489dfcbacf5d3d5"
PROFILES = ("north", "south")
OLD = {"seed", "rollback", "restore"}
EXTENDED = {"extend", "rollback", "reopen", "recover"}
JOURNAL = "output/.decisions/reviews.sqlite3"


def git(folder, *args):
    return subprocess.check_output(["git", *args], cwd=folder, text=True).strip()


def manifest(folder):
    """Hash every stopped file, including keys, databases, sidecars and hidden folders."""
    hashes = {}
    for path in folder.rglob("*"):
        if path.is_file():
            with path.open("rb") as stream:
                hashes[path.relative_to(folder).as_posix()] = hashlib.file_digest(stream, "sha256").hexdigest()
    return hashes


def profile(config, name, activate=False):
    assert config.save_mcp_config(name, f"https://{name}.invalid/mcp", f"{name}-fixture",
                                  verify_ssl=True, activate=activate)


def accounts(app, phase):
    config = app.config_manager
    if phase == "seed":
        assert config.update_security(auth_enabled=True)
        cap = config.get_capability("rag_chromadb")
        cap.installed = cap.enabled = True
        assert config.save_capability(cap)
        for name in PROFILES:
            profile(config, name, activate=name == PROFILES[0])
            app.security_manager.create_user(name, name + "-test-login-only", mcp_config_name=name,
                                             require_password_reset=False)
        app.security_manager.create_user("operator", "operator-test-login-only", role="admin",
                                         require_password_reset=False)
        assert config.save_credential("model", "custom", "model-fixture", "offline",
                                      endpoint_url="https://test.invalid", activate=True)
    if phase == "extend":
        profile(config, "later")
    if phase == "rollback":
        profile(config, "onrollback")

    expected = set(PROFILES)
    if phase in EXTENDED:
        expected.add("later")
    if phase in ("rollback", "reopen"):
        expected.add("onrollback")
    assert set(config.list_mcp_configs()) == expected
    for name in expected:
        connection = config.get_mcp_config(name)
        assert connection.url == f"https://{name}.invalid/mcp" and connection.verify_ssl
        assert connection.token == f"{name}-fixture"
    assert config.get().active_mcp_config_name == PROFILES[0]
    assert config.get().active_credential_name == "model"
    for route in (config.get_credential("model"), config.get().llm):
        assert (route.provider, route.model, route.endpoint_url) == ("custom", "offline", "https://test.invalid")
        assert route.api_key == "model-fixture"
    capability = config.get_capability("rag_chromadb")
    assert capability.installed and capability.enabled
    users = app.security_manager.list_users()
    assert {u["username"]: (u["role"], u["mcp_config_name"]) for u in users} == {
        "north": ("analyst", "north"), "south": ("analyst", "south"), "operator": ("admin", None)}
    return [{k: u[k] for k in ("id", "username", "role", "mcp_config_name", "is_enabled",
                              "require_password_reset")} for u in users]


def write_evidence(app, name, directory, workspace, provider, generation):
    stamp = f"202612{generation:02}_010101"
    marker = f"{name}report{generation}"
    runbook = f"v2_operator_runbook_{stamp}.md"
    report = f"v2_intelligence_blueprint_{stamp}.json"
    summary = f"v2_ai_summary_{stamp}.json"
    data = blueprint(62, (100 if name == "north" else 200) + generation)
    data["generated_at"] = f"2026-12-{generation:02}T01:01:01Z"
    data["overview"]["description"] = marker
    (directory / runbook).write_text(f"## {marker}\nReview {marker} in the saved window.", encoding="utf-8")
    (directory / summary).write_text(json.dumps({
        "schema_version": "2.0", "session_id": stamp, "trend_signals": {}, "risk_register": [],
        "recursive_investigations": [], "ai_summary": f"Check {marker} before deciding.",
    }), encoding="utf-8")
    (directory / report).write_text(json.dumps(data), encoding="utf-8")
    app.register_discovery_session(stamp, SimpleNamespace(total_indexes=62), [runbook, report, summary],
                                   {}, {}, [], [], 0, discovery_scope=workspace)
    provider.import_text_asset(title=f"{name}asset{generation}", asset_type="runbook_context",
                               content=f"Use {name}asset{generation} for the approved window.")
    query = f"| tstats count where index={name}"
    for start in (("-24h", "-7d") if generation == 1 else ("-1h",)):
        provider.import_text_asset(
            title="Activity", asset_type="spl_query_library", content="## Query\n" + query,
            attributes={"spl_query": query, "origin_kind": "chat_search", "earliest": start, "latest": "now"})
    provider.reindex()


def library(name, client, workspace, provider, directory, phase):
    expected = 2 if phase in EXTENDED else 1
    other = next(p for p in PROFILES if p != name)
    sessions = client.get("/api/discovery/sessions").raise_for_status().json()["sessions"]
    assert len(sessions) == expected
    records = {}
    for row in sessions:
        stamp = row["timestamp"]
        day = int(stamp[6:8])
        assert row["scope_key"] == workspace["scope_key"] and len(row["report_paths"]) == 3
        records[stamp] = [row["scope_key"], row["active_mcp_config_name"], row["report_paths"]]
        report = f"{name}report{day}"
        for path in row["report_paths"]:
            content = client.get("/reports/" + path).raise_for_status().json()["content"]
            assert report in str(content) and other not in str(content)
            records[path] = hashlib.sha256((directory / path).read_bytes()).hexdigest()
        # 3.9 has no saved-only flag. Never request generation during readback.
        if phase not in OLD:
            path = f"v2_ai_summary_{stamp}.json"
            saved = client.post("/summarize-session", headers={"X-Discovery-Workspace": workspace["scope_key"]},
                                json={"timestamp": stamp, "saved_only": True}).raise_for_status().json()
            assert saved["from_cache"] and saved["session_id"] == stamp
            assert saved["ai_summary"] == f"Check {report} before deciding."
            assert hashlib.sha256((directory / path).read_bytes()).hexdigest() == records[path]
        for marker in (report, f"{name}asset{day}"):
            text = provider.get_context(marker, 6, directory)["context_text"]
            assert marker in text and other not in text
    assert len(records) == 4 * expected
    assets = provider.list_managed_assets()["assets"]
    assert len({a["content_path"] for a in assets}) == len(assets) == 2 * expected + 1
    windows = set()
    for asset in assets:
        key = asset["asset_id"]
        detail = provider.get_managed_asset_detail(key)
        assert detail["context_body"] and key not in records
        # Derived recommendations may refresh on a *new discovery*. Always
        # compare the authored body, path, identity, time window and SPL.
        record = {k: asset[k] for k in ("title", "asset_type", "content_path", "library_status", "created_at", "tags")}
        record["body"] = detail["context_body"]
        if asset["asset_type"] == "spl_query_library":
            attrs = asset["attributes"]
            assert attrs["spl_query"] == f"| tstats count where index={name}" and attrs["latest"] == "now"
            windows.add(attrs["earliest"])
            record.update({k: attrs[k] for k in ("earliest", "latest", "spl_query", "origin_kind")})
        records[key] = record
    assert windows == ({"-24h", "-7d", "-1h"} if expected == 2 else {"-24h", "-7d"})
    return {"records": records, "asset_metadata": {a["asset_id"]: a["attributes"] for a in assets}}


def exercise(code, home, phase, revision, result):
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(code / "src"))
    os.environ.update(ANONYMIZED_TELEMETRY="False", DO_NOT_TRACK="1")
    assert git(code, "rev-parse", "HEAD") == revision
    if phase == "sidecopy":
        # The opt-in 8004 development launcher deliberately transfers less than a backup.
        from live_four import initialize
        initialize(home.parent / "launcher-source", home)
        assert not (home / "output/chat_data").exists()
    os.chdir(home)
    from fastapi.testclient import TestClient
    import web_app as app
    from app_version import APP_VERSION

    assert Path(app.__file__).resolve() == code / "src" / "web_app.py"
    if phase in OLD:
        assert APP_VERSION == "3.9.0"
    assert ("workbench.decisions" in sys.modules) == (phase not in OLD)
    snapshot = {"users": accounts(app, phase)}
    config = app.config_manager
    for name in PROFILES:
        with TestClient(app.app) as client:
            client.post("/api/auth/login", json={"username": name, "password": name + "-test-login-only"}).raise_for_status()
            info = client.get("/connection-info").raise_for_status().json()
            assert info["mcp"]["profile_name"] == name
            workspace = {**info["workspace"], "active_mcp_config_name": name}
            directory = app._discovery_scope_output_dir(workspace["scope_key"])
            provider = app.capability_manager._get_rag_provider(
                app.capability_registry.get_definition("rag_chromadb"), config.get_capability("rag_chromadb"), directory)
            if phase in ("seed", "extend"):
                write_evidence(app, name, directory, workspace, provider, 1 if phase == "seed" else 2)
            snapshot[name] = {
                "scope": workspace["scope_key"],
                **library(name, client, workspace, provider, directory, phase),
            }
            if phase == "sidecopy":
                assert client.get("/api/chat/goals").raise_for_status().json()["goals"] == []
            else:
                snapshot[name].update(check_history(app, client, name, workspace, directory, phase))
    assert snapshot["north"]["scope"] != snapshot["south"]["scope"]
    result.write_text(json.dumps(snapshot), encoding="utf-8")


def compare(before, after, phase):
    assert before["users"] == after["users"]
    for name in PROFILES:
        old, new = before[name], after[name]
        assert old["scope"] == new["scope"]
        if phase != "sidecopy":
            assert old["private"] == new["private"]
        for key, value in old["records"].items():
            assert new["records"][key] == value, (phase, name, key)
        if phase != "extend":
            assert old["records"] == new["records"]
            assert old["asset_metadata"] == new["asset_metadata"]
        if phase in ("reopen", "recover"):
            assert old["decisions"] == new["decisions"]


def run(root, head):
    code, working = root / "code", root / "data"
    working.mkdir()
    git(ROOT, "clone", "-q", "--no-local", "--no-checkout", str(ROOT), str(code))
    context = multiprocessing.get_context("spawn")
    print(f"3.9.0 {RELEASE} → development {head}", flush=True)
    snapshots, backups = {}, {}
    for phase in ("seed", "upgrade", "extend", "rollback", "reopen", "restore", "recover", "sidecopy"):
        revision = RELEASE if phase in OLD else head
        git(code, "checkout", "--quiet", "--detach", revision)
        assert not git(code, "status", "--porcelain", "--untracked-files=no")
        source = "extend" if phase in EXTENDED and phase != "extend" else "seed"
        home = working
        if phase in ("restore", "recover"):
            home = root / phase
            shutil.copytree(root / f"backup-{source}", home)
            assert manifest(home) == backups[source]
        if phase == "sidecopy":
            home = root / phase
            shutil.copytree(root / "backup-seed", root / "launcher-source")
        elif phase != "seed":
            assert manifest(home)[".config.key"] == backups["seed"][".config.key"]
        result = root / f"{phase}.json"
        worker = context.Process(target=exercise, args=(code, home, phase, revision, result))
        worker.start()
        worker.join(timeout=180)
        if worker.is_alive():
            worker.terminate()
            worker.join()
            raise SystemExit(f"{phase} timed out in the disposable installation")
        if worker.exitcode != 0:
            raise SystemExit(f"{phase} did not complete successfully for {revision}")
        actual = json.loads(result.read_text(encoding="utf-8"))
        if phase != "seed":
            compare(snapshots[source], actual, phase)
        if phase in ("seed", "extend"):
            snapshots[phase] = actual
            backup = root / f"backup-{phase}"
            shutil.copytree(home, backup)
            backups[phase] = manifest(home)
            assert manifest(backup) == backups[phase]
            assert {".config.key", "config.encrypted", "security.db"} <= backups[phase].keys()
        if phase == "rollback":
            assert manifest(home)[JOURNAL] == backups["extend"][JOURNAL]
        print(f"PASS {phase} {revision[:12]}", flush=True)
    for name, hashes in backups.items():
        assert manifest(root / f"backup-{name}") == hashes
    print("Both full stopped backups remained intact. All readbacks matched.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("This check needs Python assertions enabled.")
    if git(ROOT, "rev-parse", "v3.9.0^{commit}") != RELEASE:
        raise SystemExit("Expected the original v3.9.0 release.")
    with tempfile.TemporaryDirectory(prefix="discovery-40-") as folder:
        run(Path(folder).resolve(), git(ROOT, "rev-parse", "HEAD"))
