from pathlib import Path
import tempfile
import unittest
from hashlib import sha256
from dfir import analyze, identify, record, verify, read, digest
from upgrade_files import V1, V2, SIZE


def disk(version=V1, body=b"lost", change="delete", start=19):
    image = bytearray(version.ljust(SIZE,b"\0"))
    for gen in (1,2):
        table = bytearray(4096)
        table[64:73] = bytes([2,0,0,1,0,0,0,0,100])
        if gen == 1 or change != "delete":
            name = b"y" if gen == 2 and change == "rename" else b"x"
            data = b"new" if gen == 2 and change == "edit" else body
            block = (start if gen == 1 else 100) if version == V2 else (51 if gen == 1 else 67)
            table[128:132] = bytes([1,1,gen-1,1])
            table[132:134] = len(data).to_bytes(2,"little")
            if version == V2 and data:
                table[134:136] = block.to_bytes(2,"little")
            table[136:137] = name
            table[160:192] = sha256(data).digest()
            if 19 <= block and block*512+len(data) <= SIZE:
                image[block*512:block*512+len(data)] = data
            if change == "overlap":
                table[192:256] = table[128:192]
                table[200] = ord("z")
        bank = gen%2
        pos = (3+8*bank)*512
        image[pos:pos+4096] = table
        head = bytearray(512)
        head[:8] = b"DTFS0002" if version == V2 else b"DTFS0001"
        head[8] = gen
        head[16:48] = sha256(table).digest()
        head[480:] = sha256(head[:480]).digest()
        image[(1+bank)*512:(2+bank)*512] = head
    return bytes(image)


class Forensics(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)/"case"
        self.src = self.root.with_name("disk.img")
        self.src.write_bytes(disk())

    def acquire(self):
        return record(self.root,"acquire","operator",self.src)

    def test_history(self):
        for version, n in [(V1,8192),(V2,32768),(V2,0)]:
            image = disk(version, bytes(n))
            summary, lost = analyze(image)
            self.assertEqual(lost, {"/d/x":bytes(n)})
            self.assertEqual(summary["timeline"][0]["change"],"removed")
            self.assertEqual(summary["image_sha256"],digest(image))

    def test_live_changes(self):
        for mode, label in [("rename","path changed"),("edit","updated")]:
            summary, lost = analyze(disk(change=mode))
            self.assertFalse(lost)
            self.assertEqual(summary["timeline"][0]["change"],label)
        self.assertEqual(analyze(V2.ljust(SIZE,b"\0"))[0]["timeline"],[])

    def test_untrusted_images(self):
        for image in [bytes(SIZE), disk()[:-1], disk(V2,start=18),
                      disk(V2,start=2047,body=bytes(513)), disk(V2,change="overlap")]:
            with self.assertRaises(ValueError):
                analyze(image)
        for offset in (512, 11*512+64, 51*512):
            image = bytearray(disk())
            image[offset] ^= 1
            with self.assertRaises(ValueError):
                analyze(bytes(image))

    def test_signature_hints(self):
        self.assertEqual(identify(b"GIF89a\x20\x00\x00\x01")["height"],256)
        self.assertEqual(identify(b"%PDF-1.0")["signature"],"PDF")
        self.assertNotIn("linktype",identify(b"\xd4\xc3\xb2\xa1"))

    def test_case(self):
        self.acquire()
        record(self.root,"transfer","operator","devil")
        with self.assertRaises(ValueError):
            record(self.root,"recover","operator","/d/x")
        record(self.root,"recover","devil","/d/x")
        tip = record(self.root,"report","devil")
        self.assertEqual(verify(self.root,tip)[3],"devil")
        self.assertEqual(read(self.root/"exhibit-000003.bin"), b"lost")
        report = read(self.root/"report-000004.txt")
        for field in (b"/d/x", b"removed", b"transfer", digest(b"lost").encode()):
            self.assertIn(field,report)
        with self.assertRaises(FileExistsError):
            self.acquire()
        self.assertEqual(read(self.src), disk())

    def test_tampering(self):
        self.acquire()
        record(self.root,"recover","operator","/d/x")
        tip = record(self.root,"report","operator")
        for path in list(self.root.iterdir()):
            original = read(path)
            path.write_bytes(original+b" ")
            with self.assertRaises(ValueError):
                verify(self.root,tip)
            path.write_bytes(original)
        (self.root/"000003.json").unlink()
        (self.root/"report-000003.txt").unlink()
        with self.assertRaises(ValueError):
            verify(self.root,tip)

    def test_fail_closed(self):
        self.acquire()
        with self.assertRaises(ValueError):
            record(self.root,"recover","operator","../../x")
        (self.root/"exhibit-000002.bin").write_bytes(b"unrelated")
        with self.assertRaises(ValueError):
            record(self.root,"recover","operator","/d/x")
        self.assertEqual(read(self.root/"exhibit-000002.bin"),b"unrelated")
