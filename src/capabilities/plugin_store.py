"""Local, host-pinned declarative plugins. Runtime reads use only the installed copy."""

import hashlib
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from capabilities.models import CapabilityConfig


@dataclass(frozen=True)
class PluginRelease:
    version: str
    sha256: str


# Pins ship with the host. Neither the package nor saved settings supply a path or trust decision.
PLUGIN_CATALOG = {
    "m26_14_advisor": PluginRelease(
        version="1.2.1",
        sha256="d7365fdb56fce343ca18d8c114c86a95bbd7f4f7ddf730754c46fe5282205ceb",
    ),
}
DISTRIBUTION_ROOT = Path(__file__).resolve().parents[2] / "plugins"
MAX_PACKAGE_BYTES = 512 * 1024


class PluginError(Exception):
    """A local package operation failed. Messages are safe for the management API."""


def _release(name: str) -> PluginRelease:
    if name not in PLUGIN_CATALOG:
        raise PluginError("Unknown plugin.")
    return PLUGIN_CATALOG[name]


def _check_directory(path: Path, *, private: bool = False) -> None:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or (os.name == "nt" and info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise PluginError("Plugin directory must be a local directory without links.")
    if private and os.name != "nt" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise PluginError("The installed plugin directory must be private to this account.")


def _read(path: Path, name: str) -> tuple[bytes, dict]:
    release = _release(name)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_PACKAGE_BYTES:
        raise PluginError("Invalid plugin file.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        data = stream.read(MAX_PACKAGE_BYTES + 1)
    if len(data) > MAX_PACKAGE_BYTES or hashlib.sha256(data).hexdigest() != release.sha256:
        raise PluginError("Plugin does not match the reviewed release.")
    try:
        manifest = json.loads(data)
    except (ValueError, RecursionError) as exc:
        raise PluginError("Invalid plugin manifest.") from exc
    if (
        not isinstance(manifest, dict)
        or manifest.get("id") != name
        or manifest.get("version") != release.version
        or type(manifest.get("api_version")) is not int
        or manifest["api_version"] != 1
    ):
        raise PluginError("Incompatible plugin manifest.")
    return data, manifest


def _source(name: str) -> tuple[bytes, dict]:
    _release(name)
    _check_directory(DISTRIBUTION_ROOT)
    _check_directory(DISTRIBUTION_ROOT / name)
    return _read(DISTRIBUTION_ROOT / name / "plugin.json", name)


def package_available(name: str) -> bool:
    try:
        _source(name)
        return True
    except (OSError, PluginError):
        return False


class PluginStore:
    """One private runtime file per reviewed plugin, separate from the install media."""

    def __init__(self, config_path: Path):
        self.root = Path(config_path).absolute().parent / ".discovery-plugins"

    def _path(self, name: str) -> Path:
        _release(name)
        return self.root / f"{name}.json"

    def installed_manifest(self, config: CapabilityConfig) -> dict | None:
        """Verify the installed bytes on each use. Never fall back to the distribution."""
        release = PLUGIN_CATALOG.get(config.name)
        if (
            release is None or config.installed is not True or config.install_method != "plugin"
            or config.version != release.version
            or not isinstance(config.runtime_state, dict) or config.runtime_state.get("sha256") != release.sha256
        ):
            return None
        try:
            _check_directory(self.root, private=True)
            return _read(self._path(config.name), config.name)[1]
        except (OSError, PluginError):
            return None

    def install(self, name: str) -> dict:
        """Create a new file exclusively. Activation follows readback and a saved install record."""
        path = self._path(name)
        try:
            data, manifest = _source(name)
        except OSError as exc:
            raise PluginError("The local plugin package is missing or unreadable.") from exc
        try:
            self.root.mkdir(mode=0o700, exist_ok=True)
            _check_directory(self.root, private=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            fd = os.open(path, flags, 0o600)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                _read(path, name)
            except (OSError, PluginError):
                path.unlink(missing_ok=True)
                raise
            return manifest
        except FileExistsError as exc:
            raise PluginError("An installed file already exists. Remove the plugin before reinstalling.") from exc
        except OSError as exc:
            raise PluginError("Could not write and verify the installed plugin.") from exc

    def remove(self, name: str, *, recorded: bool = True) -> None:
        """Remove only this catalog entry's file. Never traverse links or delete a directory."""
        path = self._path(name)
        try:
            _check_directory(self.root, private=True)
            if not stat.S_ISREG(path.lstat().st_mode):
                raise PluginError("Cannot remove a linked or non-regular plugin file.")
            if not recorded:
                # Recover an interrupted install only when the unrecorded bytes are ours.
                _read(path, name)
            path.unlink()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise PluginError("Could not remove the installed plugin file.") from exc
