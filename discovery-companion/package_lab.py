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
EVIDENCE_PACKAGE = ROOT.parent / "plugins" / "m26_14_advisor" / "plugin.json"
EVIDENCE_PIN = "d7365fdb56fce343ca18d8c114c86a95bbd7f4f7ddf730754c46fe5282205ceb"


def evidence_catalog():
    """Embed only the reviewed check identities and fixed event SPL in the archive."""
    data = EVIDENCE_PACKAGE.read_bytes()
    if hashlib.sha256(data).hexdigest() != EVIDENCE_PIN:
        raise ValueError("The evidence package differs from the reviewed Companion release.")
    catalog = {}
    for pack in json.loads(data)["packs"]:
        query = pack["query"]
        catalog[pack["id"]] = (pack["kind"], hashlib.sha256(query.encode()).hexdigest(),
                               query if pack["kind"] == "events" else "")
    return catalog


def evidence_definition():
    """Independent registration. Never take SPL, a URL, a user or a job ID from the client."""
    fields = ["schema_version", "request_id", "check_id", "query_sha256", "earliest_epoch", "latest_epoch"]
    name = "run_evidence_check"
    return {
        "name": name, "title": name,
        "description": "Run one approved evidence check with caller-scoped job or paginated settings proof.",
        "inputSchema": {"type": "object", "required": fields,
                        "properties": {key: {"type": "string"} for key in fields}},
        "_meta": {"external_app_id": APP, "tags": ["discovery", "evidence"], "execution": {
            "type": "api", "method": "POST", "endpoint": f"/services/{APP}/v1/evidence",
            "headers": {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"},
            "params": {"output_mode": "json"}, "body": {key: f"${key}$" for key in fields},
        }},
    }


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
    catalog = ("CHECKS = " + repr(evidence_catalog()) + "\n").encode("utf-8")
    with archive.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz, \
            tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as bundle:
        entry = tarfile.TarInfo(f"{APP}/bin/discovery_evidence_catalog.py")
        entry.size, entry.mode = len(catalog), 0o644
        bundle.addfile(entry, io.BytesIO(catalog))
        license_text = (ROOT.parent / "LICENSE").read_bytes().replace(b"\r\n", b"\n")
        entry = tarfile.TarInfo(f"{APP}/LICENSE")
        entry.size, entry.mode = len(license_text), 0o644
        bundle.addfile(entry, io.BytesIO(license_text))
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
    evidence = options.output / f"{APP}-{VERSION}-evidence.json"
    evidence.write_text(json.dumps({"external_app_id": APP, "tools": [evidence_definition()]}, indent=2) + "\n",
                        encoding="utf-8", newline="\n")
    checksums = options.output / "SHA256SUMS"
    checksums.write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
                                 for p in (archive, registration, dependency, evidence)), encoding="utf-8", newline="\n")
    print(archive)
    print(registration)
    print(dependency)
    print(evidence)


if __name__ == "__main__":
    main()
