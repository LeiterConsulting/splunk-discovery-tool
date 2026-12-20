"""Read a versioned, data-only example bundle using just the standard library."""

import csv
import json
import re
from dataclasses import dataclass
from pathlib import Path


def same_json(left, right) -> bool:
    """Ignore object key order while keeping false, 0 and 0.0 distinct."""
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(
        right, sort_keys=True, allow_nan=False
    )


@dataclass(frozen=True)
class Example:
    manifest: dict
    inputs: dict
    expected: dict

    def verify(self, actual: dict) -> None:
        """Compare independently computed workflow results with the published answers."""
        if actual.keys() != self.expected.keys():
            raise ValueError("Results must cover exactly the declared workflows")
        for name, expected in self.expected.items():
            if not same_json(actual[name], expected):
                raise ValueError(f"{name}: result differs from {self.manifest['expected']}")


def _unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def _invalid_number(value):
    raise ValueError(f"Invalid JSON number: {value}")


def _read(folder: Path, filename: str):
    # Resolve only adjacent data files. A manifest cannot select a URL or program.
    if not isinstance(filename, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]*\.(json|csv)", filename):
        raise ValueError("Expected a local JSON or CSV filename")
    path = folder / filename
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected a regular file: {filename}")
    with path.open(encoding="utf-8", newline="") as stream:
        if path.suffix == ".csv":
            reader = csv.DictReader(stream, strict=True)
            if (
                not reader.fieldnames
                or "" in reader.fieldnames
                or len(set(reader.fieldnames)) != len(reader.fieldnames)
            ):
                raise ValueError(f"Missing or duplicate headers in {filename}")
            rows = list(reader)
            if any(None in row or None in row.values() for row in rows):
                raise ValueError(f"Ragged rows in {filename}")
            return rows
        return json.load(stream, object_pairs_hook=_unique_keys, parse_constant=_invalid_number)


def load_example(folder: Path) -> Example:
    manifest = _read(folder, "manifest.json")
    fields = {"apiVersion", "id", "version", "title", "mode", "synthetic", "workflows", "inputs", "expected"}
    if not isinstance(manifest, dict) or manifest.keys() != fields:
        raise ValueError("Missing or unsupported manifest fields")
    if manifest["apiVersion"] != "discovery.example/v1":
        raise ValueError("Unsupported example format")
    if manifest["mode"] != "offline" or manifest["synthetic"] is not True:
        raise ValueError("Only offline synthetic examples are supported")
    for key, pattern in (
        ("id", r"[a-z][a-z0-9-]*"),
        ("version", r"[0-9]+\.[0-9]+\.[0-9]+"),
        ("title", r".*\S.*"),
    ):
        if not isinstance(manifest[key], str) or not re.fullmatch(pattern, manifest[key]):
            raise ValueError(f"Invalid example {key}")
    workflows = manifest["workflows"]
    if (
        not isinstance(workflows, dict)
        or not workflows
        or workflows.keys() - {"discover", "investigate", "create"}
        or not all(isinstance(q, str) and q.strip() for q in workflows.values())
    ):
        raise ValueError("Each supported workflow needs a question")
    files = manifest["inputs"]
    if (
        not isinstance(files, dict)
        or not files
        or not all(re.fullmatch(r"[a-z][a-z0-9_]*", k) for k in files)
    ):
        raise ValueError("Invalid example input roles")
    names = [*files.values(), manifest["expected"], "manifest.json"]
    if not all(isinstance(name, str) for name in names) or len(set(names)) != len(names):
        raise ValueError("Inputs and expected results must be separate files")
    expected = _read(folder, manifest["expected"])
    if not isinstance(expected, dict) or expected.keys() != workflows.keys():
        raise ValueError("Expected results must cover exactly the declared workflows")
    return Example(manifest, {role: _read(folder, name) for role, name in files.items()}, expected)
