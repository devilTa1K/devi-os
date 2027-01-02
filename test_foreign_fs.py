"""Small deterministic metadata fixtures, independent of platform filesystem drivers."""
from pathlib import Path
import tempfile
import unittest
from zlib import compress, crc32

from dfir import analyze, record, verify
from foreign_fs import PNG


def setnum(buf, pos, value, width=4):
    buf[pos:pos+width] = value.to_bytes(width,"little")


def png():
    def chunk(kind, payload):
        return (len(payload).to_bytes(4,"big")+kind+payload+
                crc32(kind+payload).to_bytes(4,"big"))
    return PNG+chunk(b"IHDR",bytes.fromhex("00000001000000010802000000"))+chunk(
        b"IDAT",compress(bytes(4)))+chunk(b"IEND",b"")


def fat():
    buf = bytearray(66582*512)
    buf[510:512] = b"\x55\xaa"
    buf[82:90] = b"FAT32   "
    setnum(buf,11,512,2)
    buf[13], buf[16] = 1,2
    setnum(buf,14,32,2)
    setnum(buf,32,len(buf)//512)
    setnum(buf,36,512)
    setnum(buf,44,2)
    for table in (32,544):
        setnum(buf,table*512+8,0xfffffff)
    off = 1056*512
    buf[off:off+11] = b"\xe5ILE    TXT"
    setnum(buf,off+26,3,2)
    setnum(buf,off+28,600)
    buf[off+512:off+1112] = b"A"*600
    return buf


def ext():
    buf = bytearray(128*1024)
    for off, val in [(0,32),(4,128),(20,1),(32,128),(40,32),(84,11),(96,64)]:
        setnum(buf,1024+off,val)
    setnum(buf,1080,0xef53,2)
    setnum(buf,1112,128,2)
    for i in range(3):
        setnum(buf,2048+4*i,3+i)
    off = 5*1024+10*128
    for idx,val in [(0,0x81a4),(4,5),(20,1234),(32,0x80000),(40,0x1f30a),(56,1),(60,15)]:
        setnum(buf,off+idx,val)
    buf[15*1024:15*1024+5] = b"hello"
    buf[16384:16384+len(png())] = png()
    return buf


def resident(kind, data):
    row = bytearray((len(data)+31)//8*8)
    setnum(row,0,kind)
    setnum(row,4,len(row))
    setnum(row,16,len(data))
    setnum(row,20,24,2)
    row[24:24+len(data)] = data
    return row


def run(start, length):
    row = bytearray(72)
    setnum(row,0,128)
    setnum(row,4,len(row))
    row[8] = 1
    setnum(row,24,length-1,8)
    setnum(row,32,64,2)
    for p in (40,48,56):
        setnum(row,p,length*512,8)
    row[64:68] = bytes([17,length,start,0])
    return row


def nt():
    buf = bytearray(128*512)
    buf[510:512] = b"\x55\xaa"
    buf[3:11] = b"NTFS    "
    setnum(buf,11,512,2)
    buf[13], buf[64] = 1,246
    setnum(buf,40,127,8)
    setnum(buf,48,4,8)

    def entry(i, *attrs):
        row = bytearray(1024)
        row[:4] = b"FILE"
        setnum(row,4,48,2)
        setnum(row,6,3,2)
        setnum(row,20,56,2)
        row[22] = int(i<16)
        payload = b"".join(attrs)+b"\xff"*4
        row[56:56+len(payload)] = payload
        setnum(row,24,56+len(payload))
        row[48:50] = row[510:512] = row[1022:1024] = b"XX"
        start = 2048+1024*i
        buf[start:start+1024] = row

    entry(0,run(4,40),resident(176,b"\xff\xff\x00"))
    entry(6,resident(128,b"\xff"*6+bytes(10)))
    name = resident(48,bytes(64)+b"\x01\x01a\0")
    entry(16,name,resident(128,b"resident"))
    entry(17,name,run(60,2))
    buf[60*512:62*512] = b"B"*1024
    return buf


class Foreign(unittest.TestCase):
    def test_fat_chain_and_copies(self):
        buf = fat()
        self.assertEqual(list(analyze(buf)[1].values()),[b"A"*600])
        setnum(buf,32*512+16,0xfffffff)
        with self.assertRaises(ValueError):
            analyze(buf)
        setnum(buf,544*512+16,0xfffffff)
        self.assertFalse(analyze(buf)[1])
        setnum(buf,32*512+8,2)
        setnum(buf,544*512+8,2)
        with self.assertRaises(ValueError):
            analyze(buf)

    def test_ntfs(self):
        buf = nt()
        self.assertEqual(analyze(buf)[1],{"mft-16":b"resident","mft-17":b"B"*1024})
        buf[2048+16*1024+510] ^= 1
        self.assertNotIn("mft-16",analyze(buf)[1])
        buf[2048+6*1024+56+24+7] |= 16
        self.assertFalse(analyze(buf)[1])

    def test_ext4(self):
        buf = ext()
        self.assertEqual(analyze(buf)[1],{"inode-11":b"hello","png-16384":png()})
        buf[3073] |= 64
        buf[16384+len(png())-1] ^= 1
        self.assertFalse(analyze(buf)[1])
        buf[3073] |= 128
        buf[16384+len(png())-1] ^= 1
        self.assertFalse(analyze(buf)[1])

    def test_truncation(self):
        for image in (ext(),nt(),fat()):
            del image[-1:]
            with self.assertRaises(ValueError):
                analyze(image)

    def test_chain(self):
        with tempfile.TemporaryDirectory() as folder:
            image, root = Path(folder)/"test.img", Path(folder)/"case"
            image.write_bytes(ext())
            record(root,"acquire","examiner",image)
            record(root,"recover","examiner","inode-11")
            tip = record(root,"report","examiner")
            self.assertEqual(verify(root,tip)[0]["format"],"ext4")
            self.assertEqual((root/"exhibit-000002.bin").read_bytes(),b"hello")
            self.assertEqual(image.read_bytes(),ext())
            (root/"exhibit-000002.bin").write_bytes(b"wrong")
            with self.assertRaises(ValueError):
                verify(root,tip)
