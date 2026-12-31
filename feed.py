"""Signed Store snapshots. HTTPS and signature verification run on the host."""
import argparse
import base64
import json
from pathlib import Path
from urllib.parse import urlsplit
import urllib.request

import dpm

URL = "https://raw.githubusercontent.com/devilTa1K/devi-os/deviltalk/m1-process-audit/store/release.feed"
LIMIT = 1500000
PREFIX = b"DevilTalk Store 1\n"


def crypto():
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
        return ed25519
    except ImportError as exc:
        raise ValueError("Install the optional dependency with python -m pip install cryptography") from exc


def publish(key, paths, sequence):
    items = []
    for path in paths:
        raw = path.read_bytes()
        dpm.inspect(raw)
        items.append(base64.b64encode(raw).decode("ascii"))
    body = PREFIX + json.dumps([sequence, items], separators=(",", ":")).encode()
    return key.sign(body).hex().encode() + b"\n" + body


def verify(blob, root):
    if len(blob) > LIMIT or len(blob) < 130 or blob[128:129]!=b"\n":
        raise ValueError("Invalid feed length")
    public = bytes.fromhex((root/"store/feed.pub").read_text().strip())
    key = crypto().Ed25519PublicKey.from_public_bytes(public)
    from cryptography.exceptions import InvalidSignature
    body = blob[129:]
    try:
        key.verify(bytes.fromhex(blob[:128].decode("ascii")), body)
    except InvalidSignature as exc:
        raise ValueError("Store signature rejected") from exc
    if not body.startswith(PREFIX):
        raise ValueError("Invalid Store format")
    sequence, items = json.loads(body[len(PREFIX):])
    if type(sequence) is not int or sequence < 1 or not isinstance(items,list) or not 1<=len(items)<=128:
        raise ValueError("Invalid release")
    packages = {}
    for item in items:
        raw = base64.b64decode(item, validate=True)
        name, version = dpm.inspect(raw)
        ident = f"{name}-{version}"
        if ident in packages:
            raise ValueError("Duplicate package version")
        packages[ident] = raw
    return sequence, packages


def cached(root):
    path = root/"dpm-local/release.feed"
    return verify(path.read_bytes(), root) if path.exists() else (0, {})


def accept(blob, root):
    sequence, packages = verify(blob, root)
    previous, old = cached(root)
    if sequence < previous or (sequence == previous and packages != old):
        raise ValueError("Store rollback or release conflict")
    if any(packages.get(k)!=v for k,v in old.items()):
        raise ValueError("Retain previously published versions")
    dpm.collect(root, packages)
    dpm.atomic(root/"dpm-local/release.feed", blob)
    print("Verified Store release", sequence, "with", len(packages), "packages")


class Direct(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("Use the final HTTPS feed URL")


def sync(url, root=dpm.ROOT):
    if urlsplit(url).scheme!="https":
        raise ValueError("HTTPS required")
    data = bytearray()
    with urllib.request.build_opener(Direct).open(url, timeout=20) as response:
        while True:
            chunk = response.read(32768)
            if not chunk:
                break
            data.extend(chunk)
            if len(data)>LIMIT:
                raise ValueError("Feed too large")
            print("Store download", len(data), "bytes", flush=True)
    accept(bytes(data), root)


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default=URL)
    parser.add_argument("--sign", type=Path, help="External Ed25519 PEM private key")
    parser.add_argument("--sequence", type=int)
    parser.add_argument("packages", nargs="*", type=Path)
    args = parser.parse_args()
    if args.sign:
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        private = load_pem_private_key(args.sign.read_bytes(), password=None)
        if not isinstance(private,crypto().Ed25519PrivateKey) or not args.sequence or not args.packages:
            parser.error("Provide an Ed25519 key, sequence and packages")
        release = publish(private,args.packages,args.sequence)
        verify(release,dpm.ROOT)
        dpm.atomic(dpm.ROOT/"store/release.feed",release)
    else:
        sync(args.url)
