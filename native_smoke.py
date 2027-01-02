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


def receipts(output):
    image = output.read_bytes()
    pos, entries = 512, []
    while image[pos:pos+8] == b"DTCOPY58":
        head = image[pos:pos+512]
        if hashlib.sha256(head[:480]).digest() != head[480:]:
            break
        size = int.from_bytes(head[8:12], "little")
        data = image[pos+512:pos+512+size]
        assert hashlib.sha256(data).digest() == head[32:64]
        entries.append((head[72:240].rstrip(b"\0"),data))
        pos += 512 + ((size+511)//512)*512
    return entries


def extra(folder, fs):
    from filesystem_smoke import make
    from test_foreign_fs import png
    (folder/"boot.bin").write_bytes(BOOT.read_bytes())
    (folder/"test.img").write_bytes(TAG.ljust(1<<20,b"\0"))
    source = folder/"source.img"
    payload = folder/"source.png"
    payload.write_bytes(png())
    second = bytes(range(251))*(9000 if fs=='nested' else 80)
    if fs == "nested":
        with source.open("xb") as f:
            f.truncate(64<<20)
        run("mkfs.fat","-F","32",source)
        for path in ("::DIR","::DIR/SUB"):
            run("mmd","-i",source,path)
        two = folder/"two.bin"
        two.write_bytes(second)
        run("mcopy","-i",source,payload,"::ROOT.PNG")
        run("mcopy","-i",source,two,"::DIR/SUB/SECOND.BIN")
        run("mdel","-i",source,"::ROOT.PNG","::DIR/SUB/SECOND.BIN")
    else:
        if fs=="runs":
            payload.write_bytes(second)
        make(folder,"NTFS" if fs=="runs" else fs,source,payload)
    before = hashlib.sha256(source.read_bytes()).digest()
    output = folder/"output.img"
    output.write_bytes((b"DTOUT058"+(8192).to_bytes(4,"little")).ljust(4<<20,b"\0"))
    with boot(folder,"qemu-system-x86_64",59,native=True) as p:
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
        time.sleep(.8)
        save_png(screen.grab(),"scan-"+fs)
        if fs=="nested":
            screen.click(140,563) # toggle first
            screen.click(680,509) # next
            screen.click(140,563) # toggle second
            save_png(screen.grab(),"nested-queue")
        def recover(n):
            screen.click(855,509)
            screen.click(855,509)
            screen.wait("verified "+fs,lambda f:len(receipts(output))==n,timeout=45)
            screen.at(68,243,0x62EED3)
        if fs=="nested":
            screen.click(855,509)
            screen.click(855,509)
            screen.wait("first receipt",lambda f:pixel(f,68,243)==0xFF907D and len(receipts(output))==1,timeout=30)
            screen.click(855,563)
            screen.at(68,243,0x62EED3)
            saved = receipts(output)
            assert len(saved)==1 and saved[0][1]==png()
            save_png(screen.grab(),"nested-stopped")
        recover(2 if fs=="nested" else 1)
        if fs=="ext4":
            screen.click(322,509)
            screen.at(68,243,0xFF907D)
            screen.wait("PNG carving complete",lambda f:pixel(f,68,243)==0x62EED3,timeout=120)
            save_png(screen.grab(),"carved-png")
            recover(2)
        save_png(screen.grab(),"verified-"+fs)
    assert hashlib.sha256(source.read_bytes()).digest()==before
    rows=receipts(output)
    assert rows[0][1]==payload.read_bytes()
    if fs=="nested":
        assert rows[1][0].startswith(b"/DIR/SUB/") and rows[1][1]==second
        run("pwsh","-NoProfile","-File","export-native.ps1","-Disk",output,"-Output",folder/"first.bin")
        assert (folder/"first.bin").read_bytes()==png()
        assert (folder/"exhibit-002.bin").read_bytes()==second
    if fs=="ext4":
        assert rows[1][0].startswith(b"png-") and rows[1][1]==png()
    print("PASS: native",fs,"verified",len(rows),"exhibits on unmodified source",flush=True)


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(tmp))
    for name in ("nested","ext4","NTFS","runs"):
        with tempfile.TemporaryDirectory() as tmp:
            extra(Path(tmp),name)
