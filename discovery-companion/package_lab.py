"""Build the disabled app and its separately administered MCP catalog payload."""

import argparse
import io
import json
import gzip
import hashlib
import tarfile
from configparser import ConfigParser
from pathlib import Path


ROOT = Path(__file__).resolve().parent
APP = "discovery_companion_lab"
SOURCE = ROOT / "splunk" / APP
FIELDS = {
    "get_capabilities": (),
    "list_event_indexes": ("schema_version",),
    "start_index_freshness": ("schema_version", "request_id", "index", "earliest_utc", "latest_utc", "max_runtime_seconds"),
    "get_index_freshness_status": ("schema_version", "request_id"),
    "cancel_index_freshness": ("schema_version", "request_id"),
}
config = ConfigParser(interpolation=None)
config.read(SOURCE / "default" / "app.conf", encoding="utf-8")
VERSION = config["launcher"]["version"]


def definitions():
    tools = ConfigParser(interpolation=None)
    routes = ConfigParser(interpolation=None)
    tools.read(SOURCE / "default" / "tools.conf")
    routes.read(SOURCE / "default" / "restmap.conf")
    for section in tools.sections():
        declaration = tools[section]
        name = section.removeprefix("restmap:")
        method = declaration["method"].upper()
        fields = FIELDS[name]
        placeholders = {field: f"${field}$" for field in fields}
        execution = {
            "type": "api", "method": method,
            "endpoint": "/services" + routes[f"script:{declaration['endpoint_name']}"]["match"],
            "headers": {"Accept": "application/json"}, "params": {"output_mode": "json"},
        }
        if method == "POST":
            execution["headers"]["Content-Type"] = "application/x-www-form-urlencoded"
            execution["body"] = placeholders
        else:
            execution["params"].update(placeholders)
        yield {
            "name": name, "title": name,
            "description": declaration["description"],
            "inputSchema": {
                "type": "object", "required": list(fields),
                "properties": {field: {"type": "string"} for field in fields},
            },
            "_meta": {"external_app_id": APP, "execution": execution, "tags": ["discovery", "lab"]},
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    options = parser.parse_args()
    options.output.mkdir(parents=True, exist_ok=True)
    archive = options.output / f"{APP}-{VERSION}.tgz"
    with archive.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz, \
            tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as bundle:
        for source in sorted(SOURCE.rglob("*")):
            relative = source.relative_to(SOURCE)
            if relative.parts[0] not in {"default", "metadata", "appserver", "bin"}:
                continue
            if source.is_symlink():
                parser.error("Symlinks are not permitted in the app")
            if source.is_file() and source.suffix in {".py", ".conf", ".meta", ".xml", ".js", ".css"}:
                data = source.read_bytes()
                entry = tarfile.TarInfo(f"{APP}/{relative.as_posix()}")
                entry.size = len(data)
                entry.mode = 0o644
                bundle.addfile(entry, io.BytesIO(data))
    registration = options.output / f"{APP}-{VERSION}-registration.json"
    registration.write_text(json.dumps({"external_app_id": APP, "tools": list(definitions())}, indent=2) + "\n")
    checksums = options.output / "SHA256SUMS"
    checksums.write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
                                 for p in (archive, registration)), encoding="utf-8")
    print(archive)
    print(registration)


if __name__ == "__main__":
    main()
