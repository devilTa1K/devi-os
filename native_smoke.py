"""QEMU native FAT32 extraction with no COM2 channel or recovery worker."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import time
from graphics_smoke import Desktop, pixel, save_png
from smoke import boot, BOOT, TAG, enter, expect, keypress


def run(*args):
    subprocess.run(args,check=True)


def check(folder):
    (folder/"boot.bin").write_bytes(BOOT.read_bytes())
    (folder/"test.img").write_bytes(TAG.ljust(1<<20,b"\0"))
    source = folder/"source.img"
    with source.open("xb") as f:
        f.truncate(64<<20)
    run("mkfs.fat","-F","32",source)
    sample = folder/"sample.bin"
    payload = bytes(range(256))*513+b"partial last sector"
    sample.write_bytes(payload)
    run("mcopy","-i",source,sample,"::SAMPLE.BIN")
    run("mdel","-i",source,"::SAMPLE.BIN")
    before = hashlib.sha256(source.read_bytes()).digest()
    output = folder/"output.img"
    output.write_bytes((b"DTOUT058"+(2048).to_bytes(4,"little")).ljust(1<<20,b"\0"))
    with boot(folder,"qemu-system-x86_64",58,native=True) as p:
        enter(p,"login")
        expect(p,"enter passphrase",timeout=12)
        password = os.environ["GITHUB_RUN_ID"]
        for digit in password:
            keypress(p,digit)
        expect(p,"*"*len(password),timeout=8)
        keypress(p,"ret")
        expect(p,"operator: 5 minute session",timeout=160)
        enter(p,"dfir")
        screen = Desktop(p,folder)
        screen.at(862,122,0x62EED3)
        screen.click(140,509)
        time.sleep(.5)
        save_png(screen.grab(),"fat58-scan")
        screen.click(855,509)
        screen.click(855,509)
        screen.wait("native receipt",lambda f:output.read_bytes()[512:520]==b"DTCOPY58",timeout=60)
        screen.at(68,243,0x62EED3)
        screen.click(322,563)
        time.sleep(1)
        screen.at(68,243,0x62EED3)
        screen.move(915,105)
        save_png(screen.grab(),"fat58-verified")
        saved = output.read_bytes()
        screen.click(855,509)
        screen.click(855,509)
        time.sleep(.6)
        assert saved == output.read_bytes()
    assert hashlib.sha256(source.read_bytes()).digest() == before
    image = output.read_bytes()
    assert image[1024:1024+len(payload)]==payload
    assert not any(image[1024+len(payload):])
    assert image[544:576]==hashlib.sha256(payload).digest()
    assert image[992:1024]==hashlib.sha256(image[512:992]).digest()
    print("PASS: native FAT32 recovery, partial sector, source preservation and receipt",flush=True)
    dest = folder/"exhibit.bin"
    cmd = ["pwsh","-NoProfile","-File","export-native.ps1","-Disk",output,"-Output",dest]
    run(*cmd)
    assert dest.read_bytes()==payload
    assert subprocess.run(cmd,capture_output=True).returncode != 0
    assert dest.read_bytes()==payload
    dest.unlink()
    for offset in (512,545,1025):
        damaged = bytearray(image)
        damaged[offset] ^= 1
        output.write_bytes(damaged)
        assert subprocess.run(cmd,capture_output=True).returncode != 0 and not dest.exists()
    print("PASS: native export, no overwrite, damaged receipt and payload refusal",flush=True)


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(tmp))
