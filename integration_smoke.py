"""QEMU integration tests. Only disposable images in a temporary directory."""
from pathlib import Path
import tempfile
from smoke import BOOT, TAG, boot, enter, expect


def check(proc, command, answer):
    enter(proc, command)
    expect(proc, answer, timeout=14)
    print("PASS:", command, "->", answer, flush=True)


def filesystem(folder):
    disk = folder / "files.img"
    disk.write_bytes(b"DT-FILES-V1-QEMU".ljust(1 << 20, b"\0"))
    with boot(folder, "qemu-system-x86_64", 1, files=True) as p:
        check(p, "fs", "files: IDE persistent")
        check(p, "mkdir work", "saved to disk")
        check(p, "cd work", "/work")
        check(p, "put a hello", "saved to disk")
        check(p, "append a world", "saved to disk")
        check(p, "cat a", "helloworld")
        check(p, "cp a b", "saved to disk")
        check(p, "mv b /copy.bin", "saved to disk")
        check(p, "hex /copy.bin 00ff", "saved to disk")
        enter(p, "cd /")
        check(p, "rmdir work", "directory not empty")
        check(p, "mv work work/sub", "directory cycle")
        check(p, "put work/a newer", "saved to disk")
    with boot(folder, "qemu-system-x86_64", 2, files=True) as p:
        check(p, "cat work/a", "newer")
        check(p, "dump copy.bin 10", "00 ff")
    image = bytearray(disk.read_bytes())
    bank = max(range(2), key=lambda i: int.from_bytes(image[520+512*i:528+512*i], "little"))
    # Damage the current data extent of inode 2. Its previous bank must survive.
    row = (3 + bank*8)*512 + 2*64
    assert image[row+8:row+9] == b"a"
    image[(19+(2+image[row+2])*16)*512] ^= 1
    disk.write_bytes(image)
    with boot(folder, "qemu-system-x86_64", 3, files=True) as p:
        check(p, "cat work/a", "helloworld")
        check(p, "rm work/a", "saved to disk")
        check(p, "rmdir work", "saved to disk")
    image = bytearray(disk.read_bytes())
    image[512:1536] = b"x"*1024
    disk.write_bytes(image)
    with boot(folder, "qemu-system-x86_64", 4, files=True) as p:
        check(p, "put x no", "files offline")
    assert disk.read_bytes() == image
    print("PASS: recovery and write refusal")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "boot.bin").write_bytes(BOOT.read_bytes())
        (root / "test.img").write_bytes(TAG.ljust(1 << 20, b"\0"))
        filesystem(root)
