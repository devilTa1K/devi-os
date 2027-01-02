"""Privileged Linux CI. Only create and write new disposable test volumes."""
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from dfir import digest
from drive import analyze_drive
from test_foreign_fs import png


def run(*args):
    subprocess.run(args,check=True)


def exercise(root):
    disk, key, sample = root/"disk.img", root/"key", root/"sample.png"
    with disk.open("xb") as f:
        f.truncate(128 << 20)
    subprocess.run(["sfdisk","--label","gpt",disk],input=b"2048,196608,L\n",check=True)
    sample.write_bytes(png())
    key.write_bytes(os.urandom(32))
    key.chmod(0o600)
    image = root/"encrypted.img"
    with image.open("xb") as f:
        f.truncate(96 << 20)
    run("cryptsetup","luksFormat","--batch-mode","--type","luks2","--key-file",key,image)
    name = "dt-fixture-"+secrets.token_hex(6)
    run("cryptsetup","open","--key-file",key,image,name)
    try:
        fresh = Path("/dev/mapper")/name
        run("mkfs.ext4","-q","-F",fresh)
        run("debugfs","-w","-R",f"write {sample} /lost.png",fresh)
        run("debugfs","-w","-R","rm /lost.png",fresh)
    finally:
        run("cryptsetup","close",name)
    with disk.open("r+b") as f:
        f.seek(1<<20)
        f.write(image.read_bytes())
    before = digest(disk.read_bytes())
    loop = subprocess.check_output(["losetup","--find","--show","--read-only",disk],text=True).strip()
    try:
        copy = root/"copy.img"
        summary = analyze_drive(Path(loop),image=copy)
        assert summary["scheme"] == "GPT" and summary["partitions"][0]["status"] == "locked"
        assert summary["sha256"] == before == digest(copy.read_bytes())
        print("PASS: read-only block device, full acquisition and GPT inventory",flush=True)
    finally:
        run("losetup","-d",loop)
    out = root/"recovered.bin"
    opts = dict(partition=1,unlock="luks",key_file=key,expected=before)
    summary = analyze_drive(copy,**opts)
    found = next(c for c in summary["partitions"][0]["candidates"] if c["sha256"] == digest(png()))
    analyze_drive(copy,recover=found["path"],output=out,**opts)
    assert out.read_bytes() == png() and digest(copy.read_bytes()) == before
    assert digest(disk.read_bytes()) == before
    print("PASS: read-only LUKS2 recovery and unchanged disk digest",flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        exercise(Path(folder))
