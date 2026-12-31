"""Test a disposable loopback installation from HEAD or its exact release ZIP."""

import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def installer(action, env, *, expect_failure=False):
    if os.name == "nt":
        command = ["pwsh", "-NoProfile", "-NonInteractive", "-File", "install.ps1", "-" + action]
    else:
        command = ["./install.sh", "--" + action.lower()]
    # A Windows service can inherit the launcher's pipe handle. Waiting for
    # EOF would then wait for the very service this check needs to exercise.
    print(f"Checking installer action {action}", flush=True)
    with tempfile.TemporaryFile() as capture:
        try:
            result = subprocess.run(
                command, env=env, timeout=300, stdin=subprocess.DEVNULL,
                stdout=capture, stderr=subprocess.STDOUT,
            )
        finally:
            capture.seek(0)
            output = capture.read().decode("utf-8", errors="replace")
            print(output, flush=True)
    if expect_failure:
        if result.returncode == 0:
            raise RuntimeError(f"Installer unexpectedly accepted {action}")
    else:
        result.check_returncode()
    return output


def check_foreign_pid(pid, env):
    # Keep the real startup logs. A copied PID and a plausible main.py must not
    # turn an unrelated process into a verified Discovery service.
    other = Path.cwd().parent / "other installation" / "src" / "main.py"
    other.parent.mkdir(parents=True)
    other.write_text("import time\ntime.sleep(120)\n", encoding="utf-8")
    # Even a broken Start or Restart guard must not leave a replacement listener.
    env = {**env, "DISCOVERY_BIND_HOST": "invalid-test-bind"}
    with subprocess.Popen([sys.executable, str(other)], env=env) as fixture:
        try:
            saved = str(fixture.pid)
            pid.write_text(saved, encoding="ascii")
            for action in ("Status", "Start", "Stop", "Restart"):
                output = installer(action, env, expect_failure=True)
                if ("Cannot verify the saved PID" not in output or fixture.poll() is not None
                        or pid.read_text(encoding="ascii") != saved):
                    raise RuntimeError(f"{action} failed to protect another installation")
        finally:
            pid.unlink(missing_ok=True)
            fixture.terminate()


def check():
    import httpx

    from app_version import APP_VERSION
    from config_manager import ConfigManager
    from security_manager import SecurityManager

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    config = ConfigManager()
    if config.get().server.host != "127.0.0.1" or not config.update_server(port=port):
        raise RuntimeError("Fresh installations must start on loopback")
    SecurityManager()
    if not config.update_security(auth_enabled=True):
        raise RuntimeError("Could not configure the temporary installation")

    env = os.environ.copy()
    env.pop("VIRTUAL_ENV", None)
    env.pop("PYTHONPATH", None)
    env.pop("DISCOVERY_BIND_HOST", None)
    env["PYTHONUTF8"] = "1"
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    pid = Path(".dt4sms.pid")
    try:
        output = installer("Start", env)
        url = f"http://127.0.0.1:{port}/?ui=4"
        if url not in output or url not in installer("Status", env) or "using fallback port" in output:
            raise RuntimeError("Installer misreported the explicitly configured loopback port")
        manifest = json.loads(Path(".install_manifest.json").read_text(encoding="utf-8-sig"))
        if manifest["version"] != APP_VERSION or not pid.is_file():
            raise RuntimeError("Installation metadata does not match the application")
        # Simulate PID reuse even when the replacement has the same launch command.
        original = pid.stat()
        try:
            os.utime(pid, (1, 1))
            if "Cannot verify the saved PID" not in installer("Status", env, expect_failure=True):
                raise RuntimeError("Status accepted a process newer than its PID file")
        finally:
            os.utime(pid, ns=(original.st_atime_ns, original.st_mtime_ns))
        with httpx.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=2) as client:
            for _ in range(60):
                try:
                    landing = client.get("/", follow_redirects=True)
                    if landing.status_code == 200 and str(landing.url) == url:
                        break
                except httpx.TransportError:
                    pass
                time.sleep(0.5)
            else:
                raise RuntimeError("The installer did not start Discovery on the configured port")
            if client.get("/api/discovery/sessions").status_code != 401:
                raise RuntimeError("Anonymous access to discovery sessions was not rejected")
            for asset in sorted(Path("src/static").rglob("*")):
                if not asset.is_file():
                    continue
                name = asset.relative_to("src/static").as_posix()
                response = client.get("/static/" + name)
                response.raise_for_status()
                if response.content != asset.read_bytes():
                    raise RuntimeError(f"Served file differs from installation: {name}")
    finally:
        if pid.is_file():
            installer("Stop", env)

    with socket.socket() as sock:
        sock.settimeout(2)
        if pid.exists() or sock.connect_ex(("127.0.0.1", port)) == 0:
            raise RuntimeError("Installer left a PID file or listener behind")
    check_foreign_pid(pid, env)
    # A mismatched restore must stop before replacing data or announcing readiness.
    key = Path(".config.key")
    key.rename(".saved-key")
    settings = Path("config.encrypted").read_bytes()
    try:
        failure = installer("Start", env, expect_failure=True)
        if (pid.exists() or key.exists() or settings != Path("config.encrypted").read_bytes()
                or "configuration recovery required" not in failure):
            raise RuntimeError("Incomplete restore was not safely refused")
        Path(".saved-key").rename(key)
        if url not in installer("Start", env):
            raise RuntimeError("Restored installation did not return on the configured address")
        with httpx.Client(trust_env=False, timeout=5) as client:
            if client.get(f"http://127.0.0.1:{port}/api/discovery/sessions").status_code != 401:
                raise RuntimeError("Sign-in was lost on recovery")
    finally:
        if pid.is_file():
            installer("Stop", env)
    print(f"Discovery {APP_VERSION} passed install, sign-in, static files, shutdown and stopped recovery")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, metavar="PATH",
                        help="verify and install the ZIP for HEAD from a file or release directory")
    args = parser.parse_args()
    original = Path.cwd()
    with tempfile.TemporaryDirectory(prefix="discovery-install-") as temp:
        parent = Path(temp).resolve()
        if args.archive is None:
            folder = parent / "Discovery app"
            subprocess.run(["git", "clone", "-q", "--no-local", str(ROOT), str(folder)], check=True)
        else:
            from check_release_archive import extract_archive

            folder = extract_archive(args.archive, parent)
        try:
            os.chdir(folder)
            sys.path.insert(0, str(folder / "src"))
            check()
        finally:
            os.chdir(original)


if __name__ == "__main__":
    main()
