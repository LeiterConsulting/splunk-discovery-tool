"""Build the offline developer kit from an explicit list of public teaching files."""

import argparse
import hashlib
from io import BytesIO
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from examples.walkthrough import render

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "dist" / "discovery-examples-dev.zip"


def sources():
    yield "LICENSE", "LICENSE"
    yield "README.md", "examples/PORTABLE.md"
    yield "examples/connection_skills.py", "src/connection_skills.py"
    yield "examples/test_connection_skills.py", "tests/test_connection_skills.py"
    yield "show-how-it-works.html", "src/static/show-how-it-works.html"
    for name in (
        "__init__.py", "fixture.py", "web_traffic.py", "walkthrough.py", "challenges.py", "investigation.py",
        "guide/guide.css", "guide/guide.html", "guide/guide.js",
        "recipes/README.md", "recipes/__init__.py", "recipes/__main__.py", "recipes/catalog.py",
        "recipes/evidence.py", "recipes/tools.py", "recipes/consumer-review.json", "recipes/test_recipes.py",
        "recipes/burst.py", "recipes/test_burst.py",
    ):
        yield "examples/" + name, "examples/" + name
    activity = ("activity.csv", "lesson.json")
    for folder, inputs in {
        "web-traffic": ("events.csv", "report.json", "sample-request.json", "sample-response.json"),
        "potential-impact": ("report.json",),
        "missing-index": activity,
        "changing-count": activity,
        "hidden-outage": activity,
    }.items():
        for name in ("manifest.json", "expected-results.json", *inputs):
            path = f"examples/fixtures/{folder}/{name}"
            yield path, path


def build_kit():
    """Freeze file order, line endings, permissions and dates for repeatable exports."""
    buf = BytesIO()
    with ZipFile(buf, "w") as archive:
        for target, relative in sorted(sources()):
            source = ROOT / relative
            if source.resolve() != source or not source.is_file():
                raise ValueError(f"Expected a regular source file at {relative}")
            text = source.read_text(encoding="utf-8")
            if target == "show-how-it-works.html" and text != render():
                raise ValueError("Rebuild the walkthrough before exporting")
            entry = ZipInfo(target, (1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, text.encode("utf-8"), compress_type=ZIP_DEFLATED)
    return buf.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--check", action="store_true", help="Compare with an existing export without writing")
    args = parser.parse_args()
    contents = build_kit()
    if args.check:
        if args.output.read_bytes() != contents:
            parser.error("Archive differs from current examples")
    else:
        args.output.parent.mkdir(exist_ok=True, parents=True)
        with args.output.open("xb") as output:
            output.write(contents)
    print(hashlib.sha256(contents).hexdigest(), args.output.name)


if __name__ == "__main__":
    main()
