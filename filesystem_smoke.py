"""Linux CI only. Create disposable, freshly formatted volumes, never mount input images."""
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
from dfir import analyze, record, verify, digest
from test_foreign_fs import png


def check(*args):
    run(args, check=True)


def make(root, fs, img, payload):
    with img.open("xb") as stream:
        stream.truncate(64 << 20)
    if fs == "FAT32":
        check("mkfs.fat","-F","32",img)
        check("mcopy","-i",img,payload,"::LOST.PNG")
        check("mdel","-i",img,"::LOST.PNG")
    elif fs == "ext4":
        check("mkfs.ext4","-q","-F",img)
        check("debugfs","-w","-R",f"write {payload} /lost.png",img)
        check("debugfs","-w","-R","rm /lost.png",img)
    else:
        check("mkntfs","-F","-Q",img)
        mount = root/"fresh"
        mount.mkdir()
        check("sudo","ntfs-3g","-o","nodev,nosuid,noexec",img,mount)
        try:
            check("sudo","cp",payload,mount/"lost.png")
            check("sync")
            check("sudo","rm",mount/"lost.png")
        finally:
            check("sudo","umount",mount)


def exercise(fs):
    with TemporaryDirectory() as folder:
        root = Path(folder)
        image, payload, case = root/"volume.img", root/"source.png", root/"case"
        payload.write_bytes(png())
        make(root,fs,image,payload)
        before = digest(image.read_bytes())
        summary, files = analyze(image.read_bytes())
        print(fs,summary["candidates"],flush=True)
        assert summary["format"] == fs
        key = next(k for k,v in files.items() if v == png())
        record(case,"acquire","examiner",image)
        record(case,"recover","examiner",key)
        tip = record(case,"report","examiner")
        verify(case,tip)
        assert (case/"exhibit-000002.bin").read_bytes() == png()
        assert before == digest(image.read_bytes())
        print("PASS:",fs,"recovered exact deleted bytes, verified case and unchanged image",flush=True)


if __name__ == "__main__":
    for label in ("FAT32","ext4","NTFS"):
        exercise(label)
