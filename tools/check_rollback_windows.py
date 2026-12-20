"""Count saved searches that 3.5.0 could conflate on re-save. Read only, no app imports."""

import argparse
import json
from collections import Counter
from pathlib import Path

MANIFEST = "knowledge_assets_manifest.json"


def manifests(location):
    """Limit discovery to normal global and connection-specific asset directories."""
    if location.is_file():
        yield location
        return
    if not location.is_dir():
        raise ValueError("Unknown location")
    for base in (location, *location.glob("scopes/*")):
        path = base / "rag" / "chromadb" / MANIFEST
        if path.is_file():
            yield path


def inspect_manifest(path):
    # Do not call KnowledgeAssetManager.list_assets here. It can refresh a
    # legacy manifest on read. Count repeated identities within one library.
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("assets"), list):
        raise ValueError("Unexpected asset manifest")
    queries = Counter()
    unknown = 0
    for asset in payload["assets"]:
        if not isinstance(asset, dict) or not isinstance(asset.get("asset_type"), str):
            raise ValueError("Unexpected asset entry")
        attributes = asset.get("attributes") or {}
        query = attributes.get("spl_query") if isinstance(attributes, dict) else None
        if isinstance(query, str) and query.strip():
            # 3.5.0 normalizes whitespace and ignores the selected time window.
            queries[" ".join(query.split())] += 1
        elif asset["asset_type"] == "spl_query_library":
            unknown += 1
    return sum(n > 1 for n in queries.values()), unknown


def main(locations):
    conflicts = unreadable = unknown = 0
    checked = set()
    for location in locations:
        try:
            paths = list(manifests(location))
            if not paths:
                print("No standard manifests found here. Check any custom storage paths.")
                unreadable += 1
        except (OSError, ValueError):
            unreadable += 1
            continue
        for path in paths:
            if path in checked:
                continue
            try:
                repeated, unclassified = inspect_manifest(path)
            except (OSError, ValueError, RecursionError):
                unreadable += 1
                continue
            checked.add(path)
            conflicts += repeated
            unknown += unclassified

    print(f"Checked {len(checked)} libraries. Repeated queries {conflicts}. "
          f"Unclassified entries {unknown}. Unchecked locations or files {unreadable}.")
    if conflicts:
        print("Keep the SPL Library read-only on 3.5.0. Re-saving a query can overwrite another time window.")
    if unreadable or unknown:
        print("Review coverage before rollback. This check is incomplete.")
        return 2
    return int(bool(conflicts))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("locations", type=Path, nargs="+", help="Discovery output folder or explicit asset manifest")
    raise SystemExit(main(parser.parse_args().locations))
