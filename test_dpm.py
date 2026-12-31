"""Host packaging and approval tests. Never touch the user's local packages."""
import json
from pathlib import Path
import tempfile
import unittest

import dpm


class Packages(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.file = self.root / "demo.dapp"
        self.elf = (dpm.ROOT / "store" / "upper-1.dapp").read_bytes()[32:]

    def test_shipped_catalog(self):
        packages, approvals = dpm.collect(dpm.ROOT)
        for name in ("upper", "count", "reverse", "devil-code", "devil-paint"):
            data = (dpm.ROOT / "store" / (name + "-1.dapp")).read_bytes()
            self.assertEqual(dpm.inspect(data), (name, 1))
            self.assertEqual(dpm.digest(data), approvals[name + "-1"])
            self.assertIn(name, packages)

    def test_identity_and_size(self):
        for name in ("calc", "", "A", "bad/path", "../tmp", "a"*16, "a b", "1app"):
            with self.assertRaises(ValueError):
                dpm.pack(name, 1, self.elf)
        for bad in (b"", self.elf[:55], self.elf + bytes(8200)):
            with self.assertRaises(ValueError):
                dpm.pack("abc", 1, bad)
        with self.assertRaises(ValueError):
            dpm.pack("abc", 0, self.elf)
        for offset in (0, 28, 32):
            data = bytearray(dpm.pack("demo", 1, self.elf))
            data[offset] ^= 4
            with self.assertRaises(ValueError):
                dpm.inspect(bytes(data))

    def test_update_and_offline_pin(self):
        for version in (1, 2):
            self.file.write_bytes(dpm.pack("demo", version, self.elf, True))
            dpm.approve(self.file, self.root)
            with self.assertRaises(ValueError):
                dpm.approve(self.file, self.root)
        (self.root / "dpm-local" / "demo-1.dapp").unlink()
        apps, pins = dpm.collect(self.root)
        self.assertEqual(apps["demo"][0], 2)
        self.assertEqual(len(pins), 2)
        self.assertIn(bytes.fromhex(pins["demo-1"]), dpm.catalog(self.root))

    def test_tampering(self):
        self.file.write_bytes(dpm.pack("demo", 1, self.elf))
        dpm.approve(self.file, self.root)
        p = self.root / "dpm-local" / "demo-1.dapp"
        p.write_bytes(p.read_bytes()[:-1] + b"x")
        with self.assertRaises(ValueError):
            dpm.catalog(self.root)

    def test_unapproved_file_ignored(self):
        self.file.write_bytes(dpm.pack("demo", 1, self.elf))
        self.assertEqual(len(dpm.catalog(self.root)), 16)

    def test_gui_permissions(self):
        data = dpm.pack("canvas", 1, self.elf, gui=True)
        self.assertEqual(dpm.inspect(data), ("canvas", 1))
        self.assertEqual(dpm.HEADER.unpack_from(data)[3], 1024)
        with self.assertRaises(ValueError):
            dpm.pack("canvas", 1, self.elf, True, True)
        with self.assertRaises(ValueError):
            dpm.inspect(data[:28] + (1025).to_bytes(4, "little") + data[32:])
