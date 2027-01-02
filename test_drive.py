from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from zlib import crc32

from drive import analyze_drive, partitions, unlocked, View
from test_foreign_fs import ext, nt, fat, setnum, png


def mbr_entry(buf, base, index, kind, start, length):
    off = base+446+16*index
    buf[base+510:base+512] = b"\x55\xaa"
    buf[off+4] = kind
    setnum(buf,off+8,start)
    setnum(buf,off+12,length)


def gpt_image(sector):
    disk = bytearray(sector*512)
    mbr_entry(disk,0,0,238,1,511)
    entries = bytearray(16384)
    entries[0] = 1
    setnum(entries,32,40,8)
    setnum(entries,40,40+len(ext())//sector-1,8)
    for pos,other,array in [(1,511,2),(511,1,511-len(entries)//sector)]:
        disk[array*sector:array*sector+len(entries)] = entries
        head = bytearray(92)
        head[:8] = b"EFI PART"
        for off,val in [(12,92),(24,pos),(32,other),(40,34),(48,477),
                        (72,array),(80,128),(84,128),(88,crc32(entries))]:
            setnum(head,off,val)
        setnum(head,16,crc32(head))
        disk[pos*sector:pos*sector+92] = head
    disk[40*sector:40*sector+len(ext())] = ext()
    return disk


class Drives(TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.path = self.root/"disk.img"
        self.out = self.root/"file.bin"

    def test_gpt(self):
        for unit in (512,4096):
            buf = gpt_image(unit)
            self.path.write_bytes(buf)
            found = analyze_drive(self.path,sector=unit)
            self.assertEqual(found["partitions"][0]["filesystem"],"ext4")
            self.assertEqual(found["scheme"],"GPT")
            for pos in (unit+20,2*unit+32,len(buf)-unit+24):
                buf[pos] ^= 1
                with self.assertRaises(ValueError):
                    partitions(buf,unit)
                buf[pos] ^= 1

    def test_mbr(self):
        buf = bytearray(1024*512)
        mbr_entry(buf,0,0,7,1,128)
        mbr_entry(buf,0,1,15,256,768)
        mbr_entry(buf,256*512,0,131,1,256)
        buf[512:129*512] = nt()
        buf[257*512:513*512] = ext()
        self.path.write_bytes(buf)
        image = self.root/"capture.img"
        summary = analyze_drive(self.path,image=image)
        self.assertEqual(image.read_bytes(),buf)
        self.assertEqual([p["filesystem"] for p in summary["partitions"]],["NTFS","ext4"])
        analyze_drive(self.path,partition=5,recover="inode-11",output=self.out,expected=summary["sha256"])
        self.assertEqual(self.out.read_bytes(),b"hello")
        with self.assertRaises(FileExistsError):
            analyze_drive(self.path,partition=5,recover="inode-11",output=self.out)
        with self.assertRaises(ValueError):
            analyze_drive(self.path,expected="wrong")
        mbr_entry(buf,256*512,1,5,0,768)
        with self.assertRaises(ValueError):
            partitions(buf,512)
        mbr_entry(buf,0,1,7,120,768)
        with self.assertRaises(ValueError):
            partitions(buf,512)

    def test_ntfs_fragment(self):
        buf = nt()
        runs = 2048+17*1024+56+96+64
        buf[runs:runs+7] = bytes([17,1,60,17,1,254,0])
        buf[58*512:59*512] = b"C"*512
        self.path.write_bytes(buf)
        analyze_drive(self.path,raw=True,recover="mft-17",output=self.out)
        self.assertEqual(self.out.read_bytes(),b"B"*512+b"C"*512)

    def test_ext4_fragment(self):
        buf = ext()
        inode = 5*1024+10*128
        setnum(buf,inode+4,1029)
        setnum(buf,inode+46,1,2)
        setnum(buf,inode+56,20)
        setnum(buf,inode+60,0)
        leaf = 20*1024
        for offset,value in [(0,0x2f30a),(16,1),(20,30),(24,1),(28,1),(32,15)]:
            setnum(buf,leaf+offset,value)
        buf[30*1024:31*1024] = b"D"*1024
        self.path.write_bytes(buf)
        analyze_drive(self.path,raw=True,recover="inode-11",output=self.out)
        self.assertEqual(self.out.read_bytes(),b"D"*1024+b"hello")
        buf[3074] |= 8
        self.path.write_bytes(buf)
        self.assertFalse(any(e["path"]=="inode-11" for e in
                             analyze_drive(self.path,raw=True)["partitions"][0]["candidates"]))

    def test_fat_fragment(self):
        buf = fat()
        off = 1056*512
        buf[off+4*512:off+5*512] = b"Z"*512
        self.path.write_bytes(buf)
        data = b"A"*512+b"Z"*88
        opts = dict(raw=True, recover=f"fat-{off}",output=self.out,file_hash=sha256(data).hexdigest())
        for bad in ("3:2","3:1,3:1","3:1,999999:1"):
            with self.assertRaises(ValueError):
                analyze_drive(self.path,fat_runs=bad,**opts)
            self.assertFalse(self.out.exists())
        analyze_drive(self.path,fat_runs="3:1,6:1",**opts)
        self.assertEqual(self.out.read_bytes(),data)

    def test_large(self):
        with self.path.open("wb") as f:
            f.truncate(300*1024*1024)
            head = bytearray(512)
            mbr_entry(head,0,0,131,550000,256)
            f.seek(0)
            f.write(head)
            f.seek(550000*512)
            f.write(ext())
        self.assertEqual(analyze_drive(self.path)["partitions"][0]["filesystem"],"ext4")

    def test_locked(self):
        self.path.write_bytes(b"abc-FVE-FS-"+bytes(501))
        self.assertEqual(analyze_drive(self.path,raw=True)["partitions"][0]["status"],"locked")
        with patch("drive.sys.platform","linux"), patch("drive.sys.stdin.isatty",return_value=True), \
                patch("drive.subprocess.check_output",return_value="/dev/loop7"), \
                patch("drive.subprocess.run") as call, patch("drive.source",side_effect=ValueError):
            with self.path.open("rb") as f, self.assertRaises(ValueError):
                with unlocked(f,View(f,0,512),"bitlk",None):
                    self.fail()
            args = [c.args[0] for c in call.call_args_list]
            self.assertIn("--readonly",args[0])
            self.assertEqual(args[1][:2],["cryptsetup","close"])
            self.assertEqual(args[2],["losetup","--detach","/dev/loop7"])
