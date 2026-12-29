from pathlib import Path
import tempfile
import unittest
from upgrade_files import convert, upgrade, SIZE, V1, V2, sha256


class Upgrade(unittest.TestCase):
    def test_labels_and_no_clobber(self):
        with tempfile.TemporaryDirectory() as root:
            src, dst = Path(root)/"original", Path(root)/"new"
            image = V1.ljust(SIZE,b"\0")
            src.write_bytes(image)
            upgrade(src,dst)
            self.assertEqual(src.read_bytes(),image)
            self.assertEqual(dst.read_bytes(),V2.ljust(SIZE,b"\0"))
            with self.assertRaises(FileExistsError):
                upgrade(src,dst)
            with self.assertRaises(ValueError):
                convert(bytes(SIZE))

    def test_repack_and_corruption(self):
        src = bytearray(V1.ljust(SIZE,b"\0"))
        src[35*512:35*512+3] = b"abc"
        pos = 11*512+64
        src[pos:pos+9] = bytes([1,0,1,1,3,0,0,0,97])
        src[pos+32:pos+64] = sha256(b"abc").digest()
        src[1024:1033] = b"DTFS0001\x01"
        src[1040:1072] = sha256(src[11*512:19*512]).digest()
        src[1504:1536] = sha256(src[1024:1504]).digest()
        out=convert(src)
        self.assertEqual(out[19*512:19*512+3],b"abc")
        self.assertEqual(out[pos+6:pos+8],b"\x13\0")
        src[35*512]^=1
        with self.assertRaises(ValueError):
            convert(src)
