"""Reject substitutions before running an installer out of a ZIP."""

from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile, ZipInfo

from tools import check_release_archive as release


class ReleaseArchiveTests(unittest.TestCase):
    prefix = "splunk-discovery-tool-4.0.0-RC1/"
    commit = "2" * 40

    def fixture(self, *, extra=None, changed=False, linked=False, wrong=False):
        buf = BytesIO()
        with ZipFile(buf, "w") as archive:
            archive.comment = ("0" * 40 if wrong else self.commit).encode("ascii")
            for name in sorted(release.REQUIRED):
                entry = ZipInfo(self.prefix + name)
                entry.external_attr = (0o100755 if name == "install.sh" else 0o100644) << 16
                if linked and name == "install.sh":
                    entry.external_attr = 0o120755 << 16
                archive.writestr(entry, b"other" if changed and name == "install.sh" else b"fixed")
            if extra:
                archive.writestr(self.prefix + extra, b"unexpected")
        return buf.getvalue()

    def test_matches_commit_mode_and_contents(self):
        reference = (self.commit, "4.0.0-RC1", self.prefix, self.fixture())
        with patch.object(release, "release_source", return_value=reference):
            for edit in ({}, {"extra": "../unexpected"}, {"changed": True}, {"linked": True}, {"wrong": True}):
                with self.subTest(edit=edit), TemporaryDirectory() as temp:
                    base = Path(temp)
                    archive = base / "app.zip"
                    archive.write_bytes(self.fixture(**edit))
                    if edit:
                        with self.assertRaises(ValueError):
                            release.extract_archive(archive, base)
                        self.assertFalse((base / "unexpected").exists())
                    else:
                        app = release.extract_archive(archive, base)
                        self.assertEqual((app / "install.sh").read_bytes(), b"fixed")

    def test_runtime_files_are_rejected_even_if_committed(self):
        data = self.fixture(extra="output/private.json")
        reference = (self.commit, "4.0.0-RC1", self.prefix, data)
        with patch.object(release, "release_source", return_value=reference), TemporaryDirectory() as temp:
            archive = Path(temp) / "app.zip"
            archive.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "installation state"):
                release.extract_archive(archive, Path(temp))
