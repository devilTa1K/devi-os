"""Offline whole-drive inventory, acquisition and partition recovery."""
import argparse
from contextlib import contextmanager
from functools import lru_cache
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
from contextlib import nullcontext
from zlib import crc32

from dfir import identify
from foreign_fs import scan, number, chunks
from upgrade_files import require

PAGE = 1 << 20


class View:
    """Bounded random access, including on block devices without mmap."""
    def __init__(self, stream, offset, size):
        self.offset, self.size = offset, size

        @lru_cache(maxsize=8)
        def page(index):
            pos = index*PAGE
            stream.seek(offset+pos)
            n = min(PAGE, size-pos)
            data = stream.read(n)
            require(len(data) == n, "Short read")
            return data
        self.page = page

    def __len__(self):
        return self.size

    def __getitem__(self, key):
        if isinstance(key, int):
            require(0 <= key < self.size, "Outside partition")
            return self.page(key//PAGE)[key%PAGE]
        start, end, step = key.indices(self.size)
        require(step == 1, "Invalid access")
        if start >= end:
            return b""
        return b"".join(self.page(i)[max(0,start-i*PAGE):end-i*PAGE]
                        for i in range(start//PAGE,(end-1)//PAGE+1))

    def startswith(self, prefix, pos):
        return self[pos:pos+len(prefix)] == prefix


@contextmanager
def source(path, requested=None):
    mode = path.stat().st_mode
    require(stat.S_ISREG(mode) or stat.S_ISBLK(mode), "Use an image or Linux block device")
    with path.open("rb") as f:
        info = os.fstat(f.fileno())
        if stat.S_ISBLK(info.st_mode):
            require(sys.platform.startswith("linux"), "Physical input requires Linux")
            import fcntl
            def ioctl(cmd, width):
                return int.from_bytes(fcntl.ioctl(f,cmd,bytes(width)),sys.byteorder)
            require(ioctl(0x125e,4) == 1, "Source block device must already be read-only")
            size, sector = ioctl(0x80081272,8), ioctl(0x1268,4)
            require(requested in (None,sector), "Device sector mismatch")
        else:
            require(stat.S_ISREG(info.st_mode), "Invalid input")
            size, sector = info.st_size, requested or 512
        require(sector in (512,4096) and size >= sector and size%sector == 0,
                "Invalid drive size or sector")
        yield f, size, sector


def fingerprint(f, size, output=None):
    f.seek(0)
    h = sha256()
    for pos in range(0,size,4*PAGE):
        n = min(4*PAGE,size-pos)
        chunk = f.read(n)
        require(len(chunk) == n, "Acquisition short read")
        h.update(chunk)
        if output is not None:
            require(output.write(chunk) == n, "Acquisition short write")
    return h.hexdigest()


def capture(f, size, path):
    with path.open("xb") as out:
        value = fingerprint(f,size,out)
        out.flush()
        os.fsync(out.fileno())
    with path.open("rb") as saved:
        require(os.fstat(saved.fileno()).st_size == size and fingerprint(saved,size) == value,
                "Image readback mismatch")
    return value


def gpt(view, sector, last):
    def header(lba, other):
        row = bytearray(view[lba*sector:(lba+1)*sector])
        size, saved = number(row,12), number(row,16)
        row[16:20] = bytes(4)
        require(row[:8] == b"EFI PART" and 92 <= size <= sector and crc32(row[:size]) == saved
                and number(row,24,8) == lba and number(row,32,8) == other, "Bad GPT header")
        low, high, start = (number(row,i,8) for i in (40,48,72))
        n, width = number(row,80), number(row,84)
        require(1 < low <= high < last and 0 < n <= 16384 and 128 <= width <= 1024
                and width%128 == 0, "Bad GPT dimensions")
        end = start*sector+n*width
        require((2 <= start and end <= low*sector) if lba == 1 else
                (high < start and end <= last*sector), "Misplaced GPT array")
        entries = view[start*sector:end]
        require(crc32(entries) == number(row,88), "Bad GPT array CRC")
        return low, high, width, entries, row[56:72]

    primary = header(1,last)
    require(primary == header(last,1), "GPT copies disagree")
    low, high, width, entries, _ = primary
    for i in range(0,len(entries),width):
        if any(entries[i:i+16]):
            first, end = number(entries,i+32,8), number(entries,i+40,8)
            require(low <= first <= end <= high, "Invalid GPT partition")
            yield i//width+1, first, end-first+1


def mbr_entries(row):
    require(row[510:512] == b"\x55\xaa", "Missing MBR signature")
    for off in range(446,510,16):
        kind = row[off+4]
        if kind:
            yield (off-446)//16+1, kind, number(row,off+8), number(row,off+12)


def partitions(view, sector):
    last = len(view)//sector-1
    rows = list(mbr_entries(view[:512]))
    if any(kind == 238 for _,kind,_,_ in rows):
        require(len(rows) == 1, "Hybrid MBR unsupported")
        return "GPT", checked(list(gpt(view,sector,last)),last)
    require(view[sector:sector+8] != b"EFI PART" and rows, "Missing partition table")
    checked([(i,b,n) for i,_,b,n in rows],last)
    extended = (5,15,133)
    parts = [(i,b,n) for i,k,b,n in rows if k not in extended]
    logical = 5
    for _,kind,base,length in rows:
        if kind not in extended:
            continue
        current, visited = base, set()
        while True:
            require(base <= current < base+length and current not in visited and len(visited)<1024,
                    "Bad extended partition chain")
            visited.add(current)
            entries = list(mbr_entries(view[current*sector:current*sector+512]))
            require(1 <= len(entries) <= 2 and entries[0][1] not in extended, "Bad EBR")
            _,_,start,n = entries[0]
            require(start and current+start+n <= base+length, "Logical partition out of range")
            parts.append((logical,current+start,n))
            logical += 1
            if len(entries) == 1:
                break
            require(entries[1][1] in extended, "Bad EBR link")
            current = base+entries[1][2]
    return "MBR", checked(parts,last)


def checked(parts, last):
    prev = 0
    for _,start,n in sorted(parts,key=lambda p:p[1]):
        require(n and prev < start <= start+n-1 <= last, "Overlapping or invalid partitions")
        prev = start+n-1
    return parts


@contextmanager
def unlocked(f, view, kind, keyfile):
    require(sys.platform.startswith("linux") and kind in ("luks","bitlk"), "Linux unlock required")
    require(view[:6] == b"LUKS\xba\xbe" if kind == "luks" else view[3:11] == b"-FVE-FS-",
            "Encryption header mismatch")
    args = ["cryptsetup","open","--type",kind,"--readonly","--tries","1"]
    if keyfile:
        require(kind == "luks" and keyfile.is_file() and not keyfile.is_symlink()
                and not keyfile.stat().st_mode & 0o077, "Use a private LUKS key file")
        args += ["--key-file",str(keyfile.resolve())]
    else:
        require(sys.stdin.isatty(), "Use an interactive terminal for credentials")
    name = "dt-" + secrets.token_hex(10)
    loop = subprocess.check_output(["losetup","--find","--show","--read-only",
            "--offset",str(view.offset),"--sizelimit",str(len(view)),
            f"/proc/{os.getpid()}/fd/{f.fileno()}"], text=True).strip()
    require(re.fullmatch(r"/dev/loop[0-9]+",loop), "Unexpected loop device")
    try:
        subprocess.run(args+[loop,name],check=True)
        try:
            with source(Path("/dev/mapper")/name) as (plain,size,_):
                yield View(plain,0,size)
        finally:
            subprocess.run(["cryptsetup","close",name],check=True)
    finally:
        subprocess.run(["losetup","--detach",loop],check=True)


def analyze_drive(path, *, sector=None, raw=False, partition=None, unlock=None, key_file=None,
                  recover=None, output=None, layout=False, image=None, expected=None,
                  fat_runs=None, file_hash=None, fat_id=None):
    fragments = None
    if fat_runs is not None or file_hash is not None or fat_id is not None:
        require((recover or fat_id) and (partition or raw) and fat_runs and file_hash and len(fat_runs) < 8192
                and re.fullmatch(r"[0-9]+:[0-9]+(,[0-9]+:[0-9]+)*",fat_runs),
                "Specify --recover, --fat-runs START:COUNT,... and --file-hash SHA256")
        runs = [tuple(map(int,pair.split(":"))) for pair in fat_runs.split(",")]
        fragments = fat_id or recover, runs, file_hash
    require(bool(output) == bool(recover), "Use --recover ID with --output FILE")
    require(not key_file or unlock, "Key file needs --unlock")
    require(not (layout and (unlock or recover)), "Layout only")
    require(not (unlock or recover) or raw or partition, "Select --partition N or --raw")
    with source(path,sector) as (f,size,unit):
        disk = View(f,0,size)
        scheme, parts = ("raw",[(1,0,size//unit)]) if raw else partitions(disk,unit)
        if partition is not None:
            parts = [p for p in parts if p[0] == partition]
        require(parts, "No selected partitions")
        result = dict(scheme=scheme, bytes=size, sector=unit, partitions=[])
        if image or not layout:
            result["sha256"] = capture(f,size,image) if image else fingerprint(f,size)
            require(not expected or result["sha256"] == expected.lower(), "Drive hash mismatch")
        else:
            require(not expected, "No digest in layout mode")
        for index,start,length in parts:
            part = View(f,start*unit,length*unit)
            item = dict(partition=index,offset=part.offset,bytes=len(part))
            result["partitions"].append(item)
            if part[:6] == b"LUKS\xba\xbe":
                item["encryption"] = "luks"
            elif part[3:11] == b"-FVE-FS-":
                item["encryption"] = "bitlk"
            if layout or ("encryption" in item and not unlock):
                item["status"] = "locked" if "encryption" in item else "listed"
                continue
            with (unlocked(f,part,unlock,key_file) if unlock else nullcontext(part)) as volume:
                try:
                    label, files = scan(volume,large=True,fragments=fragments)
                except ValueError as exc:
                    if recover or partition or raw:
                        raise
                    item.update(status="skipped",reason=str(exc))
                    continue
                item.update(status="scanned",filesystem=label,candidates=files.items_info)
                for entry in files.items_info:
                    data = files[entry["path"]]
                    entry.update(identify(data[:4096]))
                    if entry["size"] > 4096 and entry["signature"] == "ASCII":
                        entry["signature"] = "ASCII prefix"
                    if entry["path"] == recover:
                        expected_file = entry["sha256"]
                if recover:
                    require(recover in files, "Unknown candidate")
                    # Stage alongside the destination. A hard link publishes without overwrite.
                    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
                        staging = Path(temp)/"payload"
                        with staging.open("xb") as dst:
                            for chunk in chunks(files[recover]):
                                require(dst.write(chunk) == len(chunk), "Short exhibit write")
                            dst.flush()
                            os.fsync(dst.fileno())
                        with staging.open("rb") as saved:
                            require(staging.stat().st_size == len(files[recover]) and
                                    fingerprint(saved,len(files[recover])) == expected_file,
                                    "Exhibit readback mismatch")
                        require(fingerprint(f,size) == result["sha256"], "Source changed during recovery")
                        os.link(staging,output)
                    item.update(recovered=recover,output_sha256=expected_file)
                del files
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path",type=Path)
    parser.add_argument("--sector",type=int,choices=[512,4096])
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--raw",action="store_true",help="Input is a single volume")
    group.add_argument("--partition",type=int)
    parser.add_argument("--layout",action="store_true")
    parser.add_argument("--image",type=Path,help="Create and verify a full disk copy")
    parser.add_argument("--expected",help="Require this whole-source SHA-256")
    parser.add_argument("--unlock",choices=["luks","bitlk"])
    parser.add_argument("--key-file",type=Path,help="Protected LUKS key file")
    parser.add_argument("--recover",help="Selected partition's candidate ID")
    parser.add_argument("--output",type=Path,help="New exhibit file")
    parser.add_argument("--fat-runs",help="Ordered FAT32 cluster runs START:COUNT,...")
    parser.add_argument("--file-hash",help="Known original SHA-256 for supplied FAT32 runs")
    args = parser.parse_args()
    try:
        print(json.dumps(analyze_drive(**vars(args)),indent=2))
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.error("Device command failed" if isinstance(exc,subprocess.CalledProcessError) else str(exc))


if __name__ == "__main__":
    main()
