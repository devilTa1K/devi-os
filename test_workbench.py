"""Large, non-uniform deleted exhibit plus desktop protocol and custody tests."""
from hashlib import sha256
from pathlib import Path
import tempfile
import unittest
from dfir_bridge import Desk
from drive import analyze_drive, View
from test_foreign_fs import setnum


def large_fixture(path):
    size = 40*1024*1024+117
    sectors = 100000
    boot = bytearray(512)
    boot[510:] = b"\x55\xaa"
    boot[82:90] = b"FAT32   "
    setnum(boot,11,512,2)
    boot[13], boot[16] = 1,1
    setnum(boot,14,32,2)
    setnum(boot,32,sectors)
    setnum(boot,36,800)
    setnum(boot,44,2)
    root = bytearray(512)
    root[:11] = b"\xe5ANGEL  BIN"
    setnum(root,26,3,2)
    setnum(root,28,size)
    h = sha256()
    with path.open("xb") as f:
        f.truncate(sectors*512)
        f.write(boot)
        f.seek(32*512+8)
        f.write(b"\xff"*4)
        f.seek(832*512)
        f.write(root)
        for i in range(41):
            part = bytes([i+1])*(117 if i==40 else 1<<20)
            f.write(part)
            h.update(part)
    return h.hexdigest()


class Workbench(unittest.TestCase):
    def test_stream(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, out = Path(tmp)/"disk.img", Path(tmp)/"found.bin"
            expected = large_fixture(path)
            original = View.__getitem__
            def bounded(view,key):
                if isinstance(key,slice):
                    start,end,_ = key.indices(len(view))
                    self.assertLessEqual(end-start,1<<20)
                return original(view,key)
            from unittest.mock import patch
            with patch.object(View,"__getitem__",bounded):
                result = analyze_drive(path,raw=True,recover="fat-425984",output=out)
            self.assertEqual(result["partitions"][0]["output_sha256"],expected)
            self.assertEqual(out.stat().st_size,40*1024*1024+117)
            with self.assertRaises(FileExistsError):
                analyze_drive(path,raw=True,recover="fat-425984",output=out)

    def test_actions(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/"image"
            large_fixture(source)
            desk = Desk(source,Path(tmp)/"case",raw=True)
            self.assertEqual(desk.respond(b"open /etc/passwd\n"),b"")
            self.assertIn(b"Inventory loaded",desk.respond(b"DT000000011S\n"))
            self.assertIn(b"Transferred",desk.respond(b"DT000000021T\n"))
            self.assertIn(b"Operator required",desk.respond(b"DT000000032R\n"))
            self.assertIn(b"Custody belongs",desk.respond(b"DT000000041A\n"))
            self.assertIn(b"Saved report",desk.respond(b"DT000000052H\n"))
            self.assertIn(b"verified",desk.respond(b"DT000000062V\n"))
            self.assertIn(b"Transferred",desk.respond(b"DT000000072T\n"))
            self.assertIn(b"acquisition.img",desk.respond(b"DT000000081A\n"))
            self.assertEqual(Desk.verify_saved(desk.root,desk.tip),len(desk.events))
            with self.assertRaises(ValueError):
                Desk.verify_saved(desk.root,"0"*64)
            (desk.root/"inventory.json").write_bytes(b"modified")
            with self.assertRaises(ValueError):
                Desk.verify_saved(desk.root,desk.tip)
            self.assertIn(b"Evidence changed",desk.respond(b"DT000000091V\n"))

    def test_mapped_fragments(self):
        from test_foreign_fs import fat
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/"fragmented.img"
            image = fat()
            image[1060*512:1061*512] = b"Z"*512
            source.write_bytes(image)
            data = b"A"*512+b"Z"*88
            desk = Desk(source,Path(tmp)/"case",raw=True,fat_id="fat-540672",
                        fat_runs="3:1,6:1",file_hash=sha256(data).hexdigest())
            desk.execute("operator","S")
            desk.execute("operator","R")
            self.assertEqual((desk.root/"exhibit-000002.bin").read_bytes(),data)
            desk.verify()

    def test_dtfs(self):
        from test_dfir import disk
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/"dt.img"
            source.write_bytes(disk())
            desk = Desk(source,Path(tmp)/"case")
            desk.execute("operator","S")
            desk.execute("operator","R")
            self.assertEqual((desk.root/"exhibit-000002.bin").read_bytes(),b"lost")
            desk.verify()
