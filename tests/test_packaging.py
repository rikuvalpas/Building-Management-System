import io
import tarfile
import unittest

from packaging.build import archive


class PackagingTest(unittest.TestCase):
    def test_tar_creates_parents_before_installing_files(self):
        payload = archive({"usr/share/bms/examples/Caddyfile": (b"example", 0o644)})
        with tarfile.open(fileobj=io.BytesIO(payload)) as tar:
            entries = tar.getmembers()
        self.assertEqual([entry.name for entry in entries],
                         [".", "./usr", "./usr/share", "./usr/share/bms",
                          "./usr/share/bms/examples", "./usr/share/bms/examples/Caddyfile"])
        self.assertTrue(all(entry.isdir() and entry.mode == 0o755 for entry in entries[:-1]))
        self.assertTrue(entries[-1].isfile())
