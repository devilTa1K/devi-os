import tempfile
import unittest
from hashlib import sha256
from pathlib import Path
from export_soc import export, reports, SIZE, TAGS


class Reports(unittest.TestCase):
    def setUp(self):
        self.data = b"DevilTalk SOC v1\nExample\n"
        self.image = bytearray(SIZE*2)
        for offset, label in TAGS.values():
            self.image[offset:offset+16] = label
        table = bytearray(4096)
        table[64:70] = bytes([1,0,1,5,len(self.data),0])
        table[72:77] = b"a.txt"
        table[96:128] = sha256(self.data).digest()
        self.image[11*512:19*512] = table
        header = bytearray(512)
        header[:8] = b"DTFS0001"
        header[8] = 1
        header[16:48] = sha256(table).digest()
        header[480:] = sha256(header[:480]).digest()
        self.image[1024:1536] = header
        self.image[35*512:35*512+len(self.data)] = self.data

    def test_no_clobber_and_role_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.txt"
            with self.assertRaises(ValueError):
                export(self.image, "analyst", "a.txt", out)
            self.assertFalse(out.exists())
            digest = export(self.image, "operator", "a.txt", out)
            self.assertEqual(digest, sha256(self.data).hexdigest())
            self.assertEqual(out.read_bytes(), self.data)
            with self.assertRaises(FileExistsError):
                export(self.image, "operator", "a.txt", out)

    def test_damage_refused(self):
        for pos in (0, 1024, 11*512+75, 35*512):
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                copy = bytearray(self.image)
                copy[pos] ^= 1
                reports(copy, "operator")
