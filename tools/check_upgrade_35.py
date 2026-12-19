"""Exercise committed 3.5 and the released 3.1.0 in one disposable install.

Run from a clone with the v3.1.0 tag, Discovery dependencies and chromadb.
Only the temporary clone sees the synthetic accounts and data.
"""

import multiprocessing
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
BASELINE = "068c6bfcee79b7f496b26a38a2bd0bfac103a15b"
PROFILES = ("north", "south")


def add_evidence(app, workspace, directory, provider, name, generation):
    stamp = f"202612{generation:02}_010101"
    filename = f"v2_operator_runbook_{stamp}.md"
    marker = f"{name}report{generation}"
    (directory / filename).write_text(f"## {marker}\nReview {marker} events in the saved window.", encoding="utf-8")
    app.register_discovery_session(stamp, SimpleNamespace(), [filename], {}, {}, [], [], 0, discovery_scope=workspace)
    provider.import_text_asset(
        title=f"{name}asset{generation}", asset_type="runbook_context",
        content=f"Use {name}asset{generation} to investigate the approved service window.",
    )
    provider.reindex()


def exercise(install, phase):
    # A fresh interpreter prevents cached modules or Chroma clients crossing versions.
    os.chdir(install)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(install / "src"))
    os.environ["ANONYMIZED_TELEMETRY"] = "False"
    from fastapi.testclient import TestClient
    import web_app as app
    from app_version import APP_VERSION

    assert APP_VERSION == ("3.1.0" if phase in ("seed", "rollback") else "3.5.0")
    config = app.config_manager
    if phase == "seed":
        assert config.update_security(auth_enabled=True)
        cap = config.get_capability("rag_chromadb")
        cap.installed = cap.enabled = True
        assert config.save_capability(cap)
        for name in PROFILES:
            assert config.save_mcp_config(name, f"https://{name}.invalid/mcp", f"{name}-fixture",
                                          verify_ssl=True, activate=name == PROFILES[0])
            app.security_manager.create_user(name, name + "-test-login-only", mcp_config_name=name,
                                             require_password_reset=False)
        assert config.save_credential("model", "custom", "model-fixture", "offline",
                                      endpoint_url="https://test.invalid", activate=True)
    if phase == "extend":
        assert config.save_mcp_config("later", "https://later.invalid/mcp", "later-fixture", verify_ssl=True)
    extended = phase in ("extend", "rollback", "reopen")
    expected = set(PROFILES) | ({"later"} if extended else set())
    assert set(config.list_mcp_configs()) == expected
    for name in expected:
        profile = config.get_mcp_config(name)
        assert profile.token == f"{name}-fixture" and profile.verify_ssl
        assert profile.url == f"https://{name}.invalid/mcp"
    assert config.get().active_mcp_config_name == PROFILES[0]
    assert config.get_credential("model").api_key == "model-fixture"

    for name, other in (PROFILES, PROFILES[::-1]):
        with TestClient(app.app) as client:
            login = client.post("/api/auth/login", json={"username": name, "password": name + "-test-login-only"})
            login.raise_for_status()
            info = client.get("/connection-info").json()
            assert info["mcp"]["profile_name"] == name
            workspace = {**info["workspace"], "active_mcp_config_name": name}
            directory = app._discovery_scope_output_dir(workspace["scope_key"])
            provider = app.capability_manager._get_rag_provider(
                app.capability_registry.get_definition("rag_chromadb"), config.get_capability("rag_chromadb"), directory
            )
            if phase in ("seed", "extend"):
                add_evidence(app, workspace, directory, provider, name, 2 if extended else 1)
            sessions = client.get("/api/discovery/sessions").json()["sessions"]
            assert len(sessions) == (2 if extended else 1)
            for row in sessions:
                assert row["scope_key"] == workspace["scope_key"]
                generation = int(row["timestamp"][6:8])
                report = f"{name}report{generation}"
                # Both tenants intentionally have the same timestamps and filenames.
                content = client.get("/reports/" + row["report_paths"][0]).json()["content"]
                assert report in content and other not in content
                for marker in (report, f"{name}asset{generation}"):
                    result = provider.get_context(marker, 6, directory)
                    assert marker in result["context_text"] and other not in result["context_text"]
                    assert result["index_summary"]["index_schema_version"] == (2 if phase == "seed" else 3)
    print(f"{phase} ({APP_VERSION}) passed", flush=True)


def main():
    if not __debug__:
        raise SystemExit("This check needs Python assertions enabled.")
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    tag = subprocess.check_output(["git", "rev-parse", "v3.1.0^{commit}"], cwd=ROOT, text=True).strip()
    if tag != BASELINE:
        raise SystemExit("Expected the original v3.1.0 release tag.")
    with tempfile.TemporaryDirectory(prefix="discovery-upgrade-") as tmp:
        install = Path(tmp).resolve() / "install"
        subprocess.run(["git", "clone", "-q", "--no-local", "--no-checkout", str(ROOT), str(install)], check=True)
        context = multiprocessing.get_context("spawn")
        for phase in ("seed", "upgrade", "extend", "rollback", "reopen"):
            revision = tag if phase in ("seed", "rollback") else head
            subprocess.run(["git", "checkout", "-q", "--detach", revision], cwd=install, check=True)
            worker = context.Process(target=exercise, args=(install, phase))
            worker.start()
            worker.join()
            if worker.exitcode:
                raise SystemExit(f"{phase} failed for {revision}")


if __name__ == "__main__":
    main()
