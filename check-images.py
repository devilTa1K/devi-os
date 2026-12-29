"""Compare DT1 launch measurements with local binaries. Python 3.9+."""
import argparse
import hashlib
import struct
from pathlib import Path


EXPECTED = {
    "hello.bin": 1, "badwrite.bin": 1, "hello_seg.elf": 1, "data.elf": 1,
    "rotest.elf": 1, "nxtest.elf": 1, "exittest.elf": 1, "snoop.elf": 33,
    "echo.elf": 33, "calc.elf": 33, "notes.elf": 97, "send.elf": 161,
    "recv.elf": 257, "review.elf": 17, "view.elf": 545,
}


def launches(lines):
    head = bytes(32)
    expected = 0
    start = None
    parts = []
    for line in lines:
        row = line.split()
        if not row or row[0] != "DT1":
            continue
        if len(row) != 8:
            raise ValueError("partial DT1 line")
        seq, tick, kind, tid, arg = map(int, row[1:6])
        if seq != expected or row[6].lower() != head.hex():
            raise ValueError(f"gap or broken link at #{seq}")
        head = hashlib.sha256(head + struct.pack("<QQBBQ", seq, tick, kind, tid, arg)).digest()
        if head.hex() != row[7].lower():
            raise ValueError(f"wrong hash at #{seq}")
        expected += 1
        if 14 <= kind <= 17:
            if not start or start[0] != tid or kind != 14 + len(parts):
                raise ValueError(f"unexpected image word at #{seq}")
            parts.append(arg.to_bytes(8, "big"))
            if kind == 17:
                yield (*start, b"".join(parts).hex())
                start = None
                parts.clear()
        elif parts:
            raise ValueError(f"interrupted image at #{seq}")
        else:
            # Boot demos also emit START but have no program manifest.
            start = (tid, arg) if kind == 2 else None
    if parts:
        raise ValueError("truncated measurement")


def check(lines, images):
    records = list(launches(lines))
    if not records:
        raise ValueError("no measured launches")
    for tid, caps, digest in records:
        if digest not in images:
            raise ValueError(f"thread {tid}: unknown image {digest}")
        if caps != EXPECTED.get(images[digest]):
            raise ValueError(f"thread {tid}: unexpected capabilities {caps}")
    return records


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", nargs="?", type=Path, default=Path("serial.log"))
    args = parser.parse_args()
    folder = Path(__file__).resolve().parent / "user" / "hello"
    try:
        images = {hashlib.sha256(p.read_bytes()).hexdigest(): p.name
                  for p in folder.iterdir() if p.name in EXPECTED}
        with args.log.open(encoding="ascii") as stream:
            for tid, caps, digest in check(stream, images):
                print(f"t{tid} {images[digest]} caps={caps} SHA-256={digest}")
    except (ValueError, OSError, struct.error) as error:
        parser.error(str(error))
