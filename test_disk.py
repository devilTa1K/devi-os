import hashlib
import unittest
from smoke import TAG, snapshot


def make_block(generation=1, note=b"hello"):
    block = bytearray(512)
    block[:8] = b"DTNOTE01"
    block[8:16] = generation.to_bytes(8, "little")
    block[16] = len(note)
    block[17:17+len(note)] = note
    block[480:] = hashlib.sha256(block[:480]).digest()
    return block


class DiskLayout(unittest.TestCase):
    def test_boundaries(self):
        self.assertEqual(len(TAG), 16)
        for message in (b"", b"a", b"x" * 63):
            self.assertEqual(snapshot(make_block(2, message), 1),
                             (2, [message] + [b""] * 5))

    def test_refuse_wrong_slot_and_bad_content(self):
        for block in (make_block(2), make_block(1, b"bad\n"), make_block(1, b"x"*64),
                      make_block()[:480], bytes(512)):
            self.assertIsNone(snapshot(block, 2))

    def test_every_corrupt_byte_rejected(self):
        for offset in range(512):
            block = make_block()
            block[offset] ^= 1
            self.assertIsNone(snapshot(block, 2))
