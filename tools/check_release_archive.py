"""Verify a Discovery release ZIP against a trusted commit before executing it."""

import hashlib
from io import BytesIO
from pathlib import Path
import re
import stat
import subprocess
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = {
    "install.sh", "install.ps1", "requirements.txt", "src/main.py",
    "src/app_version.py", "src/config_manager.py", "src/security_manager.py",
}
PRIVATE = {".config.key", "config.encrypted", "security.db", ".dt4sms.pid", ".venv", "output",
           ".discovery-plugins", "build", "dist", ".env", "node_modules"}


def _git(*args):
    # Always compare the distributed LF bytes, even on a Windows checkout.
    return subprocess.check_output(
        ["git", "-c", "core.autocrlf=false", "-c", "core.eol=lf", *args], cwd=ROOT
    )


def release_source(revision="HEAD"):
    commit = _git("rev-parse", "--verify", revision + "^{commit}").decode("ascii").strip()
    source = _git("show", f"{commit}:src/app_version.py").decode("utf-8")
    version = re.search(r'^APP_VERSION = "(\d+\.\d+\.\d+(?:-(?:p|RC)[1-9]\d*)?)"$', source, re.M)
    if not version:
        raise ValueError("Cannot determine the committed Discovery version")
    prefix = f"splunk-discovery-tool-{version[1]}/"
    # Use Git's own export-ignore rules. Compare uncompressed contents, since
    # ZIP timestamps and compression can vary across platforms and Git builds.
    reference = _git("archive", "--format=zip", "-0", f"--prefix={prefix}", commit)
    return commit, version[1], prefix, reference


def extract_archive(archive: Path, parent: Path, revision="HEAD") -> Path:
    """Return a new installation directory under the caller's disposable parent."""
    commit, _, prefix, reference = release_source(revision)
    folder = parent / prefix
    if archive.is_dir():
        archive = archive / (folder.name + ".zip")
    with archive.open("rb") as stream, ZipFile(BytesIO(reference)) as expected:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        stream.seek(0)
        with ZipFile(stream) as package:
            if package.comment != commit.encode("ascii"):
                raise ValueError("Release ZIP does not identify the expected commit")
            if sorted(package.namelist()) != sorted(expected.namelist()):
                raise ValueError("Release ZIP paths or member counts differ from Git")
            paths = {name.removeprefix(prefix) for name in expected.namelist()}
            if not REQUIRED <= paths or PRIVATE.intersection(p.split("/")[0].casefold() for p in paths):
                raise ValueError("Git export lacks required files or includes installation state")
            folder.mkdir()
            # Derive paths only from trusted Git names. Never extract archive
            # links, metadata or files over an existing path.
            for entry in expected.infolist():
                name = entry.filename
                member = package.getinfo(name)
                mode = member.external_attr >> 16
                kind = stat.S_IFDIR if entry.is_dir() else stat.S_IFREG
                if (member.orig_filename != name or not name.startswith(prefix)
                        or "\\" in name or ":" in name or "//" in name or ".." in name.split("/")
                        or stat.S_IFMT(mode) not in (0, kind)
                        or member.file_size != entry.file_size):
                    raise ValueError(f"Invalid release ZIP member: {name}")
                if entry.is_dir():
                    continue
                executable = bool((entry.external_attr >> 16) & 0o111)
                if bool(mode & 0o111) != executable:
                    raise ValueError(f"Release ZIP executable bit differs from Git: {name}")
                data = package.read(member)
                if data != expected.read(entry):
                    raise ValueError(f"Release ZIP content differs from Git: {name}")
                target = folder / name.removeprefix(prefix)
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as output:
                    output.write(data)
                if executable:
                    target.chmod(0o755)
    print(f"Verified {folder.name} at {commit} (ZIP SHA-256 {digest})", flush=True)
    return folder
