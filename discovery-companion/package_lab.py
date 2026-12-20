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
RULES = ROOT.parent / "src" / "discovery_dependencies.py"


def dependency_definition():
    """Opt in separately from the five Index Freshness registrations."""
    name = "get_object_dependencies"
    fields = ["schema_version", "kind", "offset"]
    return {
        "name": name, "title": name,
        "description": "Read caller-scoped references for views, view_details, view_bindings, saved_searches, saved_search_details, macros or data_models, or metadata for indexes or lookup_files.",
        "inputSchema": {
            "type": "object", "required": fields,
            "properties": {key: {"type": "string"} for key in fields},
        },
        "_meta": {"external_app_id": APP, "tags": ["discovery", "dependencies"], "execution": {
            "type": "api", "method": "GET", "headers": {"Accept": "application/json"},
            "endpoint": f"/services/{APP}/v1/dependencies",
            "params": {"output_mode": "json", **{key: f"${key}$" for key in fields}},
        }},
    }


def definitions():
    tools = ConfigParser(interpolation=None)
    routes = ConfigParser(interpolation=None)
    tools.read(SOURCE / "default" / "tools.conf", encoding="utf-8")
    routes.read(SOURCE / "default" / "restmap.conf", encoding="utf-8")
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
        for source in [RULES, *sorted(SOURCE.rglob("*"))]:
            relative = Path("bin") / RULES.name if source == RULES else source.relative_to(SOURCE)
            if relative.parts[0] not in {"default", "metadata", "appserver", "bin"}:
                continue
            if source.is_symlink():
                parser.error("Symlinks are not permitted in the app")
            if source.is_file() and source.suffix in {".py", ".conf", ".meta", ".xml", ".js", ".css"}:
                # Only text files are allowed here. Keep checkout settings out of the archive.
                data = source.read_bytes().replace(b"\r\n", b"\n")
                entry = tarfile.TarInfo(f"{APP}/{relative.as_posix()}")
                entry.size = len(data)
                entry.mode = 0o644
                bundle.addfile(entry, io.BytesIO(data))
    registration = options.output / f"{APP}-{VERSION}-registration.json"
    registration.write_text(json.dumps({"external_app_id": APP, "tools": list(definitions())}, indent=2) + "\n",
                            encoding="utf-8", newline="\n")
    dependency = options.output / f"{APP}-{VERSION}-dependencies.json"
    dependency.write_text(json.dumps({"external_app_id": APP, "tools": [dependency_definition()]}, indent=2) + "\n",
                          encoding="utf-8", newline="\n")
    checksums = options.output / "SHA256SUMS"
    checksums.write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
                                 for p in (archive, registration, dependency)), encoding="utf-8", newline="\n")
    print(archive)
    print(registration)
    print(dependency)


if __name__ == "__main__":
    main()
