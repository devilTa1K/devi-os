"""QEMU integration tests. Only disposable images in a temporary directory."""
from pathlib import Path
import tempfile
import sys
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


def network(folder):
    import os
    import socketserver
    import threading
    from smoke import keypress

    class Echo(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            if data == b"hello":
                sock.sendto(b"guest-to-host-ok", self.client_address)

    class Web(socketserver.StreamRequestHandler):
        def handle(self):
            self.request.settimeout(5)
            first = self.rfile.readline()
            while self.rfile.readline() not in (b"", b"\r\n"):
                pass
            if first == b"GET /test HTTP/1.0\r\n":
                self.wfile.write(b"HTTP/1.0 200 OK\r\nContent-Length: 12\r\n\r\nhttp-host-ok")

    local = ("127.0.0.1", 0)
    with socketserver.UDPServer(local, Echo) as udp, socketserver.TCPServer(local, Web) as http:
        for server in (udp, http):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with boot(folder, "qemu-system-x86_64", 5, network=True) as p:
                check(p, "wan", "RTL8139 off")
                check(p, "wan on", "operator only")
                check(p, "login", "enter passphrase")
                password = os.environ["GITHUB_RUN_ID"]
                for digit in password:
                    keypress(p, digit)
                expect(p, "*" * len(password), timeout=8)
                keypress(p, "ret")
                expect(p, "operator: 5 minute session", timeout=35)
                check(p, "get 10.0.2.2", "network disabled")
                check(p, "wan on", "RTL8139 on")
                check(p, "udp 10.0.2.2 0 bad", "invalid address")
                check(p, f"udp 10.0.2.2 {udp.server_address[1]} hello", "guest-to-host-ok")
                check(p, f"get 10.0.2.2 {http.server_address[1]} /test", "http-host-ok")
                check(p, "logout", "guest: SECRET revoked")
                check(p, "wan", "RTL8139 off")
        finally:
            udp.shutdown()
            http.shutdown()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "boot.bin").write_bytes(BOOT.read_bytes())
        (root / "test.img").write_bytes(TAG.ljust(1 << 20, b"\0"))
        if sys.argv[1:] == ["--network-ci"]:
            network(root)
        else:
            filesystem(root)
