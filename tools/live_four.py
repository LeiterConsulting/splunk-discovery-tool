"""Opt-in loopback Discovery 4 server with a separate, persistent runtime."""

import argparse
import os
import shutil
import sqlite3
import sys
from contextlib import chdir, closing
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_HOME = Path.home() / ".local" / "share" / "discovery-four-live"
MARKER = ".discovery-4-live"
PORT = 8004


def _backup(source, target):
    with closing(sqlite3.connect(source.resolve().as_uri()+"?mode=ro", uri=True)) as src, \
            closing(sqlite3.connect(target)) as dest:
        src.backup(dest)
        if dest.execute("PRAGMA quick_check").fetchone() != ("ok",):
            raise RuntimeError("The copied database failed its integrity check.")


def _copy_file(source, target):
    source, target = Path(source), Path(target)
    if source.is_symlink():
        raise ValueError("Linked runtime files are unsupported.")
    if source.suffix in {".sqlite3", ".db", ".sqlite"}:
        _backup(source, target)
    else:
        shutil.copy2(source, target)
    return str(target)


def _accounts(source):
    from security_manager import SecurityManager

    SecurityManager()
    with closing(sqlite3.connect("file:security.db?mode=rw", uri=True)) as db, db:
        db.execute("ATTACH DATABASE ? AS original", ((source/"security.db").as_uri()+"?mode=ro",))
        # Import local identities only. Sign in again on the new origin.
        columns = ", ".join(row[1] for row in db.execute("PRAGMA main.table_info(users)"))
        db.execute(f"INSERT INTO main.users ({columns}) SELECT {columns} FROM original.users")
        if not db.execute("SELECT 1 FROM main.users WHERE role='admin' AND is_enabled=1").fetchone():
            raise ValueError("An existing enabled administrator is required.")


def _skip(directory, names):
    transient = {"runtime_jobs", "runtime_state.json", "verification-v3", "chat_memory", "chat_data",
                 ".decisions", "workbench", "environment_memory"}
    return [name for name in names if name in transient or name.endswith(("-wal", "-shm", "-journal"))]


def initialize(source, home):
    """Snapshot once. Never refresh over locally authored decisions or changes."""
    from config_manager import ConfigManager

    source, home = source.resolve(), home.resolve()
    if home.exists() or home.is_relative_to(source) or source.is_relative_to(home):
        raise ValueError("Choose a new independent runtime directory.")
    output = source / "output"
    if not output.is_dir() or not all((source/name).is_file() for name in (".config.key", "config.encrypted", "security.db")):
        raise ValueError("Select a complete local Discovery installation.")
    if (source/"security.db").is_symlink() or output.is_symlink() or any(p.is_symlink() for p in output.rglob("*")):
        raise ValueError("Linked runtime data is unsupported.")
    home.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=home.parent, prefix=".four-init-") as tmp:
        stage = Path(tmp)
        with chdir(stage):
            for name in (".config.key", "config.encrypted"):
                _copy_file(source/name, stage/name)
            manager = ConfigManager()
            cfg = manager.get()
            if not cfg.security.auth_enabled or cfg.security.auth_provider != "local_password":
                raise ValueError("This migration requires a local-password installation with sign-in enabled.")
            cfg.security.external_api_enabled = cfg.security.external_mcp_enabled = False
            if not manager.save(cfg):
                raise RuntimeError("Unable to store the independent configuration.")
            _accounts(source)
            shutil.copytree(output, "output", copy_function=_copy_file, ignore=_skip)
            Path(MARKER).write_text("1\n", encoding="utf-8")
        if home.exists():
            raise FileExistsError("A runtime already exists.")
        stage.rename(home)


class SameOrigin:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] in {"http", "websocket"}:
            headers = dict(scope["headers"])
            host, origin = headers.get(b"host", b""), headers.get(b"origin")
            if host not in {b"127.0.0.1:8004", b"localhost:8004"} or (origin and origin != b"http://"+host):
                if scope["type"] == "websocket":
                    return await send({"type": "websocket.close", "code": 1008})
                from starlette.responses import Response
                return await Response(status_code=403)(scope, receive, send)
            if scope["type"] == "http" and scope["path"] == "/" and not scope.get("query_string"):
                from starlette.responses import RedirectResponse
                return await RedirectResponse("/?ui=4")(scope, receive, send)
        await self.app(scope, receive, send)


def serve(home):
    import uvicorn

    if not all((home/name).is_file() for name in (MARKER, ".config.key", "config.encrypted", "security.db")):
        raise ValueError("Initialize a separate live runtime first.")
    with chdir(home):
        import web_app

        if not web_app.is_auth_enabled() or web_app.get_auth_provider() != "local_password":
            raise ValueError("This launcher requires local sign-in.")
        web_app.AUTH_SESSION_COOKIE_NAME = "dt4sms_four_session"
        web_app.app.state.fixed_sign_in = True
        web_app.app.add_middleware(SameOrigin)
        state = web_app.SERVER_STARTUP_STATE
        print(f"Discovery startup commit={state['commit']} fingerprint={state['fingerprint']}", flush=True)
        print("Discovery 4 · live · http://127.0.0.1:8004/?ui=4", flush=True)
        uvicorn.run(web_app.app, host="127.0.0.1", port=PORT, access_log=False, log_level="warning")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--home", type=Path, default=DEFAULT_HOME)
    parser.add_argument("--initialize-from", type=Path, help="Copy a 3.x installation once, without starting the server.")
    args = parser.parse_args()
    os.umask(0o077)
    sys.path.insert(0, str(ROOT / "src"))
    if args.initialize_from:
        initialize(args.initialize_from, args.home)
        print("Independent live runtime initialized. No sessions, API tokens or queued jobs migrated.")
    else:
        serve(args.home.resolve())
