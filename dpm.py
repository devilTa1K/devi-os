"""Offline DevilTalk catalog tooling. No third-party Python dependencies."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import tempfile

ROOT = Path(__file__).resolve().parent
HEADER = struct.Struct("<8sI16sI")
MAGIC = b"DTDAPP01"
MAX = 8192
RESERVED = set("calc notes send recv review echo snoop exittest hello badwrite helloelf data rotest nxtest view".split())


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check_name(name):
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,14}", name) or name in RESERVED:
        raise ValueError("Use 1-15 lowercase letters, digits or hyphens. Start with a letter and avoid built-ins.")


def pack(name, version, elf, keyboard=False, gui=False, desktop=False):
    if sum((gui, desktop, keyboard))>1:
        raise ValueError("Choose either window events or terminal input")
    check_name(name)
    if not 1 <= version <= 9999:
        raise ValueError("Version must be 1 through 9999")
    if len(elf) < 64 or len(elf) > MAX-HEADER.size or elf[:7] != b"\x7fELF\x02\x01\x01":
        raise ValueError("Expected a little-endian ELF64 file of at most 8160 bytes")
    if struct.unpack_from("<HH", elf, 16) != (2, 62):
        raise ValueError("Expected x86-64 ET_EXEC")
    return HEADER.pack(MAGIC, version, name.encode(), 3072 if desktop else 1024 if gui else 33 if keyboard else 1) + elf


def inspect(data):
    if not HEADER.size <= len(data) <= MAX:
        raise ValueError("Bad package length")
    magic, version, field, caps = HEADER.unpack_from(data)
    name = field.rstrip(b"\0").decode("ascii")
    if pack(name, version, data[32:], caps == 33, caps == 1024, caps == 3072) != data:
        raise ValueError("Invalid package header")
    return name, version


def atomic(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        f.write(data)
    try:
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def read_index(path):
    return json.loads(path.read_text(encoding="utf8")) if path.exists() else {}


def collect(root, remote=None):
    packages = {}
    approvals = {}
    for folder in (root / "store", root / "dpm-local"):
        for file, sha in read_index(folder / "approved.json").items():
            if not re.fullmatch(r"[a-z][a-z0-9-]{0,14}-[1-9][0-9]{0,3}", file):
                raise ValueError("Invalid approval name")
            if not re.fullmatch("[a-f0-9]{64}", sha):
                raise ValueError("Invalid SHA-256")
            if file in approvals and approvals[file] != sha:
                raise ValueError("Conflicting package version")
            approvals[file] = sha
            path = folder / (file + ".dapp")
            if not path.exists():
                continue  # An older installed version can still run without its source.
            data = path.read_bytes()
            name, version = inspect(data)
            if file != f"{name}-{version}" or digest(data) != sha:
                raise ValueError(f"Unapproved package contents: {path}")
            if name not in packages or version > packages[name][0]:
                packages[name] = (version, data)
    if remote is None:
        from feed import cached
        remote = cached(root)[1]
    for key, data in remote.items():
        name, version = inspect(data)
        sha = digest(data)
        if key in approvals and approvals[key]!=sha:
            raise ValueError("Online package conflicts with local approval")
        approvals[key] = sha
        if name not in packages or version > packages[name][0]:
            packages[name] = (version, data)
    if len(packages) > 16 or len(approvals) > 128:
        raise ValueError("Catalog limit: 16 apps and 128 version approvals")
    return packages, approvals


def catalog(root=ROOT):
    packages, approvals = collect(root)
    pins = b"".join(bytes.fromhex(h) for h in approvals.values())
    data = b"".join(struct.pack("<I", len(raw)) + raw for _, raw in sorted(packages.values(), key=lambda v: inspect(v[1])[0]))
    magic = b"DTCAT002" if (root/"dpm-local/release.feed").exists() else b"DTCAT001"
    return struct.pack("<8sII", magic, len(approvals), len(packages)) + pins + data


def approve(path, root=ROOT):
    data = path.read_bytes()
    name, version = inspect(data)
    packages, pins = collect(root)
    key = f"{name}-{version}"
    if key in pins or version <= packages.get(name, (0,))[0]:
        raise ValueError("Use a new, higher version")
    if len(pins) >= 128 or (name not in packages and len(packages) >= 16):
        raise ValueError("Catalog full")
    folder = root / "dpm-local"
    index = folder / "approved.json"
    approved = read_index(index)
    approved[key] = digest(data)
    atomic(folder / (key + ".dapp"), data)
    atomic(index, (json.dumps(approved, indent=2) + "\n").encode())
    print("Approved", key, digest(data))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pack")
    p.add_argument("name")
    p.add_argument("version", type=int)
    p.add_argument("elf", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--desktop", action="store_true")
    p.add_argument("--gui", action="store_true")
    p.add_argument("--input", action="store_true")
    sub.add_parser("approve").add_argument("package", type=Path)
    sub.add_parser("catalog")
    args = parser.parse_args()
    if args.cmd == "pack":
        data = pack(args.name, args.version, args.elf.read_bytes(), args.input, args.gui, args.desktop)
        if args.output.suffix != ".dapp":
            parser.error("Use a .dapp output file")
        atomic(args.output, data)
        print(args.output, digest(data))
    elif args.cmd == "approve":
        approve(args.package)
    else:
        result = catalog()
        atomic(ROOT / "target" / "devil-store.cat", result)
        print("Devil Store catalog ready:", len(result), "bytes")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        raise SystemExit(str(error))
