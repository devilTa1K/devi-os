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


class Chain:
    """Verify one ordered DT1 stream, retaining at most one partial launch."""

    def __init__(self):
        self.head = bytes(32)
        self.expected = 0
        self.start = None
        self.parts = []

    def accept(self, line):
        row = line.split()
        if not row or row[0] != "DT1":
            return None, None
        if len(row) != 8:
            raise ValueError("partial DT1 line")
        event = seq, tick, kind, tid, arg = tuple(map(int, row[1:6]))
        if seq != self.expected or row[6].lower() != self.head.hex():
            raise ValueError(f"gap or broken link at #{seq}")
        head = hashlib.sha256(self.head + struct.pack("<QQBBQ", *event)).digest()
        if head.hex() != row[7].lower():
            raise ValueError(f"wrong hash at #{seq}")
        launch = None
        if 14 <= kind <= 17:
            if not self.start or self.start[0] != tid or kind != 14 + len(self.parts):
                raise ValueError(f"unexpected image word at #{seq}")
            self.parts.append(arg.to_bytes(8, "big"))
            if kind == 17:
                launch = (*self.start, b"".join(self.parts).hex())
                self.start = None
                self.parts.clear()
        elif self.parts:
            raise ValueError(f"interrupted image at #{seq}")
        else:
            self.start = (tid, arg) if kind == 2 else None
        self.head = head
        self.expected += 1
        return event, launch

    def finish(self):
        if self.parts:
            raise ValueError("truncated measurement")


def launches(lines):
    chain = Chain()
    for line in lines:
        _, launch = chain.accept(line)
        if launch is not None:
            yield launch
    chain.finish()


def approved_images(root):
    """Measure the ELF payload, after authenticating the full local container."""
    import dpm
    _, pins = dpm.collect(root)
    result = {}
    for folder in (root / "store", root / "dpm-local"):
        for key, pin in pins.items():
            path = folder / (key + ".dapp")
            if not path.is_file():
                continue
            data = path.read_bytes()
            if dpm.digest(data) != pin:
                raise ValueError(f"package digest mismatch: {key}")
            _, _, _, caps = dpm.HEADER.unpack_from(data)
            result.setdefault((dpm.digest(data[32:]), caps), path.name)
    from feed import cached
    for key, data in cached(root)[1].items():
        caps = dpm.HEADER.unpack_from(data)[3]
        result.setdefault((dpm.digest(data[32:]), caps), key+".dapp")
    return result


def check(lines, images, packages=None):
    records = list(launches(lines))
    if not records:
        raise ValueError("no measured launches")
    for tid, caps, digest in records:
        if packages is not None and (digest, caps) in packages:
            continue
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
        packages = approved_images(folder.parent.parent)
        with args.log.open(encoding="ascii") as stream:
            for tid, caps, digest in check(stream, images, packages):
                label = packages.get((digest, caps), images.get(digest))
                print(f"t{tid} {label} caps={caps} SHA-256={digest}")
    except (ValueError, OSError, struct.error) as error:
        parser.error(str(error))
