"""Build release media from one Git commit in a new directory."""

import argparse
import hashlib
from io import BytesIO
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile, ZipInfo

from check_release_archive import extract_archive, release_source


def build(output: Path):
    commit, version, prefix, exported = release_source()
    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        raise FileExistsError(f"Choose a new release directory: {output}")
    with TemporaryDirectory(dir=output.parent) as scratch:
        temp = Path(scratch)
        media = temp / "media"
        media.mkdir()
        archive = media / (prefix.rstrip("/") + ".zip")
        # Use stored entries and fixed timestamps so different host clocks,
        # time zones and zlib versions produce the same installer bytes.
        with ZipFile(BytesIO(exported)) as source, ZipFile(archive, "x") as package:
            package.comment = commit.encode("ascii")
            for member in sorted(source.infolist(), key=lambda f: f.filename):
                entry = ZipInfo(member.filename)
                entry.create_system = 3
                if member.is_dir():
                    entry.external_attr = (0o40755 << 16) | 0x10
                else:
                    executable = (member.external_attr >> 16) & 0o111
                    entry.external_attr = (0o100755 if executable else 0o100644) << 16
                package.writestr(entry, source.read(member))

        # Run both companion builders from verified export bytes only.
        code = extract_archive(archive, temp, commit)
        examples = media / f"discovery-examples-{version}.zip"
        python = [sys.executable, "-B", "-S"]
        subprocess.run([*python, "-m", "tools.package_examples", "--output", examples], cwd=code, check=True)
        companion = temp / "companion"
        subprocess.run([*python, "discovery-companion/package_lab.py", companion], cwd=code, check=True)
        for line in (companion / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ")
            if Path(name).name != name or not name.startswith("discovery_companion_lab-"):
                raise ValueError("Unexpected Companion filename")
            item = companion / name
            if hashlib.sha256(item.read_bytes()).hexdigest() != digest:
                raise ValueError(f"Companion checksum mismatch for {name}")
            shutil.copyfile(item, media / name)
        files = sorted(media.iterdir())
        if len(files) != 6:
            raise ValueError("Expected two ZIPs, one Splunk app and three registration files")
        checksums = "".join(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n" for f in files)
        (media / "SHA256SUMS").write_text(checksums, encoding="ascii", newline="\n")
        media.rename(output)
        print(checksums, end="")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new release directory")
    build(parser.parse_args().output)
