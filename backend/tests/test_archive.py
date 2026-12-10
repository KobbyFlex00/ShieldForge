import io
import os
import stat
import tempfile
import unittest
import zipfile

from sfcore.archive import ArchiveError, extract_zip, member_path


def make_zip(entries):
    """entries: list of (name, data) or (ZipInfo, data)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    buf.seek(0)
    return buf


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dest = os.path.join(self.tmp.name, "ws")
        os.mkdir(self.dest)

    def extract(self, buf, max_files=100, max_bytes=10_000):
        return extract_zip(buf, self.dest, max_files=max_files, max_bytes=max_bytes)

    def test_normal_archive(self):
        st = self.extract(make_zip([("repo-main/app.py", "print(1)"), ("repo-main/sub/", ""),
                                    ("repo-main/sub/x.php", "<?php"), ("repo-main/node_modules/a.js", "x")]))
        self.assertEqual((st.files, st.skipped), (2, 1))
        self.assertTrue(os.path.isfile(os.path.join(self.dest, "repo-main", "sub", "x.php")))
        self.assertFalse(os.path.exists(os.path.join(self.dest, "repo-main", "node_modules")))

    def test_member_path_rules(self):
        self.assertEqual(member_path("./a/./b.py"), "a/b.py")
        self.assertEqual(member_path("a\\b.py"), "a/b.py")
        self.assertIsNone(member_path("dir/"))
        for bad in ("../evil.py", "a/../../evil.py", "/etc/passwd", "C:/win.ini", "a\\..\\..\\x", "a\x00b"):
            with self.assertRaises(ArchiveError, msg=bad):
                member_path(bad)

    def test_zip_slip_rejected_and_nothing_written_outside(self):
        with self.assertRaisesRegex(ArchiveError, "traversal"):
            self.extract(make_zip([("ok.py", "1"), ("../../escaped.py", "pwned")]))
        self.assertFalse(os.path.exists(os.path.join(self.tmp.name, "escaped.py")))

    def test_symlink_rejected(self):
        info = zipfile.ZipInfo("link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        with self.assertRaisesRegex(ArchiveError, "symbolic link"):
            self.extract(make_zip([(info, "/etc/passwd")]))

    def test_limits(self):
        with self.assertRaisesRegex(ArchiveError, "more than 2 files"):
            self.extract(make_zip([(f"f{i}.py", "x") for i in range(3)]), max_files=2)
        bomb = make_zip([("bomb.txt", "0" * 50_000)])  # compresses to ~100 bytes
        with self.assertRaisesRegex(ArchiveError, "expands to more than"):
            self.extract(bomb, max_bytes=10_000)

    def test_duplicates_empty_and_garbage(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("a.py", "1")
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                zf.writestr("a.py", "2")
        buf.seek(0)
        with self.assertRaisesRegex(ArchiveError, "duplicate"):
            self.extract(buf)
        with self.assertRaisesRegex(ArchiveError, "no files"):
            self.extract(make_zip([("only-a-dir/", "")]))
        with self.assertRaisesRegex(ArchiveError, "not a valid ZIP"):
            self.extract(io.BytesIO(b"not a zip at all"))


if __name__ == "__main__":
    unittest.main()
