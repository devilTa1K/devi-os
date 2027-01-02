"""Copy an offline, clean V1 shared disk to a new V2 image. Never edit V1."""
from pathlib import Path
from hashlib import sha256
import re
import os
import tempfile

SIZE = 1 << 20
V1 = b"DT-FILES-V1-QEMU".ljust(512,b"\0")
V2 = b"DT-FILES-V2-QEMU".ljust(512,b"\0")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def parse(image, bank, *, dynamic=False):
    """Validate one committed tree. V2 parsing is opt-in for offline analysis."""
    used = set()
    magic = b"DTFS0002" if dynamic else b"DTFS0001"
    header = image[(1+bank)*512:(2+bank)*512]
    if not any(header):
        return None
    generation = int.from_bytes(header[8:16], "little")
    require(header[:8] == magic and generation and generation%2 == bank
            and sha256(header[:480]).digest() == header[480:], "Bad V1 header")
    table = bytearray(image[(3+8*bank)*512:(11+8*bank)*512])
    require(sha256(table).digest() == header[16:48] and not any(table[:64]), "Bad table")
    names, parents, dirs, data = set(), {}, {0}, {}
    for i in range(1,64):
        row = table[64*i:64*(i+1)]
        if not any(row):
            continue
        kind, parent, side, length = row[:4]
        name = bytes(row[8:8+length])
        n = int.from_bytes(row[4:6], "little")
        start = int.from_bytes(row[6:8], "little")
        if dynamic:
            end = start + (n+511)//512
            require(n <= 32768 and (19 <= start and end <= 2048 if n else start == 0),
                    "Invalid V2 extent")
            require(used.isdisjoint(range(start, end)), "Overlapping V2 extents")
            used.update(range(start, end))
        else:
            require(n <= 8192 and start == 0, "Invalid V1 extent")
        require(kind in (1,2) and side <= 1
                and re.fullmatch(rb"[a-zA-Z0-9._-]{1,24}",name) and name not in (b".",b"..")
                and not any(row[8+length:32]) and (parent,name) not in names, "Invalid inode")
        parents[i] = parent
        names.add((parent,name))
        if kind == 2:
            require(not n and not side and not any(row[32:]), "Invalid directory")
            dirs.add(i)
        else:
            pos = (start if dynamic else 19+((i-1)*2+side)*16)*512
            payload = image[pos:pos+n]
            require(sha256(payload).digest() == row[32:], "Corrupt file")
            data[i] = payload
    for i in parents:
        visited = set()
        while i:
            require(i not in visited and parents[i] in dirs, "Invalid parent or cycle")
            visited.add(i)
            i = parents[i]
    return generation, table, data


def convert(image):
    require(len(image)==SIZE and image[:512]==V1,"Expected the 1 MiB V1 shared volume")
    candidates = [c for bank in (0,1) if (c:=parse(image,bank))]
    out = bytearray(SIZE)
    out[:512] = V2
    if not candidates:
        require(not any(image[1536:]), "Refusing an ambiguous uncommitted V1 volume")
        return out
    _, table, data = max(candidates, key=lambda c:c[0])
    cursor = 19
    for i,payload in data.items():
        if payload:
            table[64*i+6:64*i+8] = cursor.to_bytes(2,"little")
            out[cursor*512:cursor*512+len(payload)] = payload
            cursor += (len(payload)+511)//512
    out[11*512:19*512] = table
    h = bytearray(512)
    h[:8] = b"DTFS0002"
    h[8] = 1
    h[16:48] = sha256(table).digest()
    h[480:] = sha256(h[:480]).digest()
    out[1024:1536] = h
    return out


def upgrade(source, destination):
    require(source.is_file() and not source.is_symlink() and source.stat().st_size==SIZE,
            "Expected a regular V1 image")
    output = convert(source.read_bytes())
    # Publish the complete file by creating a new link. Existing destinations
    # are never replaced, even when two launchers start simultaneously.
    with tempfile.TemporaryDirectory(dir=destination.parent) as folder:
        tmp = Path(folder)/"converted"
        with tmp.open("xb") as f:
            f.write(output)
            f.flush()
            os.fsync(f.fileno())
        require(tmp.read_bytes()==output,"V2 readback failed")
        os.link(tmp,destination)


if __name__=="__main__":
    upgrade(Path("deviltalk-files.img"), Path("deviltalk-files-v2.img"))
    print("Created deviltalk-files-v2.img. The V1 image remains unchanged.")
