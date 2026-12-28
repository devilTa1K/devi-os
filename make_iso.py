"""Wrap a DevilTalk BIOS disk in an ISO 9660 El Torito image using ISOLINUX and MEMDISK."""
import argparse
import hashlib
from pathlib import Path
import struct
import io
import tarfile
import urllib.request

BLOCK = 2048
BOOT_LBA = 24
RELEASE = "syslinux-6.03.tar.xz"
URL = "https://www.kernel.org/pub/linux/utils/boot/syslinux/" + RELEASE
# https://www.kernel.org/pub/linux/utils/boot/syslinux/sha256sums.asc
SHA = "26d3986d2bea109d5dc0e4f8c4822a459276cf021125e8c9f23c3cca5d8c850e"


def syslinux():
    """Use just the BIOS binaries from the pinned upstream distribution."""
    archive = Path("target") / RELEASE
    if archive.is_file():
        data = archive.read_bytes()
    else:
        print("Downloading", URL, flush=True)
        with urllib.request.urlopen(URL, timeout=60) as response:
            data = response.read(32 * 1024 * 1024)
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError("Syslinux archive checksum mismatch")
    if not archive.exists():
        archive.parent.mkdir(exist_ok=True, parents=True)
        archive.write_bytes(data)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:xz") as tar:
        def get(name):
            member = tar.getmember("syslinux-6.03/bios/" + name)
            if not member.isfile() or not 0 < member.size < 1024 * 1024:
                raise ValueError("Bad Syslinux BIOS component")
            return tar.extractfile(member).read()
        return get("core/isolinux.bin"), get("com32/elflink/ldlinux/ldlinux.c32"), get("memdisk/memdisk")



def both(n, size=4):
    return n.to_bytes(size, "little") + n.to_bytes(size, "big")


def record(name, extent, size, directory=False):
    length = 33 + len(name) + (len(name) % 2 == 0)
    return (bytes([length, 0]) + both(extent) + both(size) +
            bytes([126, 1, 1, 0, 0, 0, 0, 2 if directory else 0, 0, 0]) +
            both(1, 2) + bytes([len(name)]) + name).ljust(length, b"\0")


def build(raw, tools=None):
    if len(raw) < 1024 or raw[510:512] != b"\x55\xaa":
        raise ValueError("Expected a bootimage BIOS disk with a valid MBR")
    # SeaBIOS hard-disk emulation lacks EDD. Start ISOLINUX in no-emulation
    # mode and let MEMDISK provide a BIOS disk with 512-byte LBA reads.
    loader, c32, memdisk = syslinux() if tools is None else tools
    image = bytearray(loader)
    if len(image) < 64:
        raise ValueError("ISOLINUX binary too short")
    # El Torito boot information table at offset 8, checksum from byte 64.
    words = image[64:] + bytes((-len(image)) % 4)
    checksum = sum(n for (n,) in struct.iter_unpack("<I", words)) & 0xffffffff
    struct.pack_into("<IIII40x", image, 8, 16, BOOT_LBA, len(image), checksum)
    cylinders = (len(raw) + 516095) // 516096
    disk = raw.ljust(cylinders * 516096, b"\0")
    cfg = (f"DEFAULT deviltalk\nPROMPT 0\nTIMEOUT 1\nLABEL deviltalk\n"
           f"  KERNEL /memdisk\n  INITRD /devil.bin\n"
           f"  APPEND harddisk c={cylinders} h=16 s=63\n").encode("ascii")
    files = [(b"ISOLINUX.BIN;1", image), (b"LDLINUX.C32;1", c32),
             (b"MEMDISK.;1", memdisk), (b"ISOLINUX.CFG;1", cfg),
             (b"DEVIL.BIN;1", disk)]
    blocks = BOOT_LBA
    layout = []
    for name, content in files:
        layout.append((name, blocks, content))
        blocks += (len(content) + BLOCK - 1) // BLOCK
    blocks += 150  # zero padding for read-ahead by BIOS CD drivers
    iso = bytearray(blocks * BLOCK)

    def sector(n):
        return memoryview(iso)[n*BLOCK:(n+1)*BLOCK]

    primary = sector(16)
    primary[:7] = b"\x01CD001\x01"
    primary[8:40] = b"DEVILTALK".ljust(32)
    primary[40:72] = b"DEVILTALK_OS".ljust(32)
    primary[80:88] = both(blocks)
    primary[120:132] = both(1, 2) * 2 + both(BLOCK, 2)
    primary[132:140] = both(10)
    primary[140:144] = (19).to_bytes(4, "little")
    primary[148:152] = (20).to_bytes(4, "big")
    primary[156:190] = record(b"\0", 21, BLOCK, True)
    primary[190:813] = b" " * 623
    primary[813:881] = (b"2026010100000000\0" * 2 + b"0000000000000000\0" * 2)
    primary[881] = 1
    desc = sector(17)
    desc[:7] = b"\x00CD001\x01"
    desc[7:39] = b"EL TORITO SPECIFICATION".ljust(32, b"\0")
    desc[71:75] = (22).to_bytes(4, "little")
    sector(18)[:7] = b"\xffCD001\x01"
    for n, order in [(19, "little"), (20, "big")]:
        sector(n)[:10] = (b"\x01\x00" + (21).to_bytes(4, order) +
                          (1).to_bytes(2, order) + bytes(2))
    root = (record(b"\0", 21, BLOCK, True) + record(b"\1", 21, BLOCK, True) +
            record(b"BOOT.CAT;1", 22, BLOCK))
    for name, lba, content in sorted(layout):
        root += record(name, lba, len(content))
        iso[lba * BLOCK:lba * BLOCK + len(content)] = content
    sector(21)[:len(root)] = root
    catalog = sector(22)
    catalog[0] = 1
    catalog[30:32] = b"\x55\xaa"
    checksum = -sum(struct.unpack("<16H", catalog[:32])) & 65535
    catalog[28:30] = struct.pack("<H", checksum)
    catalog[32:44] = struct.pack("<BBHBBHI", 0x88, 0, 0, 0, 0, 4, BOOT_LBA)
    return bytes(iso)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("disk", type=Path, nargs="?",
                        default=Path("target/x86_64-deviltalk/debug/bootimage-deviltalk.bin"))
    parser.add_argument("--output", type=Path, default=Path("target/deviltalk.iso"))
    args = parser.parse_args()
    if args.output.resolve() == args.disk.resolve() or args.output.suffix.lower() != ".iso":
        parser.error("Use a distinct .iso output")
    data = build(args.disk.read_bytes())
    args.output.parent.mkdir(exist_ok=True, parents=True)
    with args.output.open("xb") as output:
        output.write(data)
    print(hashlib.sha256(data).hexdigest(), args.output)
