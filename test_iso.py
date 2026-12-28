import unittest
import struct
from make_iso import build, BLOCK


class BootISO(unittest.TestCase):
    def test_bad_input(self):
        with self.assertRaises(ValueError):
            build(bytes(4096))

    def test_catalog_and_payload(self):
        disk = bytearray(10000)
        disk[510:512] = b"\x55\xaa"
        disk[513:] = b"z" * (len(disk) - 513)
        iso = build(disk, (bytes(4096), bytes(16384), bytes(2048)))
        self.assertEqual(iso[16*BLOCK:16*BLOCK+7], b"\x01CD001\1")
        self.assertEqual(struct.unpack_from("<I", iso, 16*BLOCK+80)[0]*BLOCK, len(iso))
        catalog = struct.unpack_from("<I", iso, 17*BLOCK+71)[0] * BLOCK
        self.assertEqual(sum(struct.unpack_from("<16H", iso, catalog)) % 65536, 0)
        self.assertEqual(iso[catalog+32:catalog+34], b"\x88\x00")
        boot = struct.unpack_from("<I", iso, catalog+40)[0] * BLOCK
        self.assertEqual(struct.unpack_from("<III", iso, boot+8), (16, boot//BLOCK, 4096))
        self.assertIn(bytes(disk), iso)
        self.assertIn(b"APPEND harddisk", iso)
        self.assertIn(b"LDLINUX.C32;1", iso)
        self.assertEqual(disk[446], 0)
