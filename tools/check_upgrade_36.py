"""Upgrade, roll back and reopen synthetic private data from 3.5.0 or 4.0.0.

Use --from-release 4.0.0 for the 4.1 migration. The original baseline tag,
application requirements and chromadb must be available.
"""

import argparse
import hashlib
import json
import runpy

from check_upgrade_35 import RELEASE_35, ROOT, main
from check_rollback_windows import inspect_manifest

BASELINES = {"3.5.0": RELEASE_35, "4.0.0": "cbb50adfb51172ea9633cf8189bf04fd1ce56861"}


def check_assets(install, phase, name, provider, directory):
    """Check the content and identity of old and new assets, even on the old reader."""
    extended = phase in ("extend", "rollback", "reopen")
    query = f"| tstats count as event_count where index={name}"
    if phase == "extend":
        for start in ("-24h", "-7d"):
            provider.import_text_asset(
                title="Service activity", asset_type="spl_query_library", content="## Query\n" + query,
                attributes={"spl_query": query, "origin_kind": "chat_search", "earliest": start, "latest": "now"},
            )
        provider.reindex()

    manifest = provider.indexer.get_asset_manifest_path()
    raw = manifest.read_bytes()
    assert inspect_manifest(manifest) == (int(extended), 0)
    assert manifest.read_bytes() == raw
    assets = provider.list_managed_assets()["assets"]
    assert len(assets) == (4 if extended else 1)
    assert len({row["content_path"] for row in assets}) == len(assets)
    records = {}
    windows = set()
    for asset in assets:
        detail = provider.get_managed_asset_detail(asset["asset_id"])
        assert detail and detail["context_body"]
        if asset["asset_type"] == "spl_query_library":
            attrs = asset["attributes"]
            assert attrs["spl_query"] == query and attrs["latest"] == "now"
            windows.add(attrs["earliest"])
        records[asset["asset_id"]] = [asset["content_path"], detail["context_body"], asset["attributes"]]
    assert windows == ({"-24h", "-7d"} if extended else set())
    for report in directory.glob("v2_operator_runbook_*.md"):
        records[report.name] = hashlib.sha256(report.read_bytes()).hexdigest()
    assert len(records) == (6 if extended else 2)

    # Keep comparisons outside the install, across processes and code switches.
    baseline = install.parent / f"{name}.json"
    if phase != "seed":
        before = json.loads(baseline.read_text(encoding="utf-8"))
        assert {key: records[key] for key in before} == before
        if phase != "extend":
            assert records == before
    if phase in ("seed", "extend"):
        baseline.write_text(json.dumps(records, sort_keys=True), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-release", choices=BASELINES, default="3.5.0")
    previous = parser.parse_args().from_release
    version = runpy.run_path(str(ROOT / "src" / "app_version.py"))["APP_VERSION"]
    main(previous, BASELINES[previous], version, "HEAD", check_assets, target_schema=4)
