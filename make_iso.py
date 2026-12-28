"""Wrap a DevilTalk BIOS disk in an ISO 9660 El Torito hard-disk boot image."""
import argparse
import hashlib
from pathlib import Path
import struct

BLOCK = 2048
BOOT_LBA = 24


def both(n, size=4):
    return n.to_bytes(size, "little") + n.to_bytes(size, "big")


def record(name, extent, size, directory=False):
    length = 33 + len(name) + (len(name) % 2 == 0)
    return (bytes([length, 0]) + both(extent) + both(size) +
            bytes([126, 1, 1, 0, 0, 0, 0, 2 if directory else 0, 0, 0]) +
            both(1, 2) + bytes([len(name)]) + name).ljust(length, b"\0")


def build(raw):
    if len(raw) < 1024 or raw[510:512] != b"\x55\xaa":
        raise ValueError("Expected a bootimage BIOS disk with a valid MBR")
    # Supply CHS geometry for firmware emulating a hard disk. Retain any
    # existing MBR partitions and never modify the input file.
    disk = bytearray(raw)
    if not any(disk[446:510]):
        cylinder = 16 * 63 * 512
        count = (len(raw) + cylinder - 1) // cylinder
        if count > 1024:
            raise ValueError("Boot image exceeds emulated CHS limit")
        disk.extend(bytes(count * cylinder - len(raw)))
        end = count - 1
        disk[446:462] = bytes([128, 0, 2, 0, 0x83, 15, 63 | ((end >> 2) & 192),
                               end & 255]) + struct.pack("<II", 1, len(disk)//512 - 1)
    blocks = BOOT_LBA + (len(disk) + BLOCK - 1) // BLOCK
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
            record(b"BOOT.CAT;1", 22, BLOCK) + record(b"DEVIL.BIN;1", BOOT_LBA, len(disk)))
    sector(21)[:len(root)] = root
    catalog = sector(22)
    catalog[0] = 1
    catalog[30:32] = b"\x55\xaa"
    checksum = -sum(struct.unpack("<16H", catalog[:32])) & 65535
    catalog[28:30] = struct.pack("<H", checksum)
    catalog[32:44] = struct.pack("<BBHBBHI", 0x88, 4, 0, disk[450], 0, 1, BOOT_LBA)
    iso[BOOT_LBA*BLOCK:BOOT_LBA*BLOCK + len(disk)] = disk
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
