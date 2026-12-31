"""Synthetic DT1 regression tests. Run with python -m unittest test_images."""
import hashlib
import runpy
import struct
import unittest
from pathlib import Path

check = runpy.run_path(str(Path(__file__).with_name("check-images.py")))["check"]
digest = bytes.fromhex("00" + "ff" * 31)
images = {digest.hex(): "calc.elf"}
events = [(2, 123, 33)] + [(14 + i, 123, n) for i, n in enumerate(struct.unpack(">4Q", digest))]


def stream(rows):
    head = bytes(32)
    for seq, (kind, tid, arg) in enumerate(rows):
        prev = head.hex()
        head = hashlib.sha256(head + struct.pack("<QQBBQ", seq, 7, kind, tid, arg)).digest()
        yield f"DT1 {seq} 7 {kind} {tid} {arg} {prev} {head.hex()}"


class Measurements(unittest.TestCase):
    def test_round_trip(self):
        rows = [(2, 1, 7)] + events + [(11, 123, 0)] + events
        self.assertEqual(check(stream(rows), images), [(123, 33, digest.hex())] * 2)

    def test_rejections(self):
        for rows in ([], events[:-1], events[1:], events[:2] + events[3:],
                     events[:2] + [(11, 123, 0)], events[:-1] + [(17, 124, 0)],
                     [(2, 123, 8)] + events[1:], events[:-1] + [(17, 123, 1)]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                check(stream(rows), images)

    def test_edited_and_missing_lines(self):
        lines = list(stream(events))
        for bad in (lines[1:], [lines[0].replace(" 33 ", " 1 ")] + lines[1:]):
            with self.assertRaises(ValueError):
                check(bad, images)


    def test_package_measurement(self):
        module = runpy.run_path(str(Path(__file__).with_name("check-images.py")))
        root = Path(__file__).resolve().parent
        packages = module["approved_images"](root)
        raw = (root / "store" / "upper-1.dapp").read_bytes()
        sha = hashlib.sha256(raw[32:]).digest()
        parts = [(14+i, 9, n) for i, n in enumerate(struct.unpack(">4Q", sha))]
        self.assertEqual(check(stream([(2, 9, 33)] + parts), {}, packages),
                         [(9, 33, sha.hex())])
        with self.assertRaises(ValueError):
            check(stream([(2, 9, 97)] + parts), {}, packages)
