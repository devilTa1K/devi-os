"""QEMU integration tests. Only disposable images in a temporary directory."""
from pathlib import Path
import hashlib
import tempfile
import sys
from smoke import BOOT, TAG, boot, enter, expect, keypress


def check(proc, command, answer):
    enter(proc, command)
    expect(proc, answer, timeout=14)
    print("PASS:", command, "->", answer, flush=True)


def full_file(folder, disk):
    # Independent encoder: last inode, second extent, last possible sector.
    image = bytearray(1 << 20)
    image[:16] = b"DT-FILES-V1-QEMU"
    payload = bytes(range(256)) * 32
    row = bytearray(64)
    row[:6] = bytes([1, 0, 1, 4, 0, 32])
    row[8:12] = b"full"
    row[32:] = hashlib.sha256(payload).digest()
    table = bytes(4096-64) + row
    header = bytearray(512)
    header[:8] = b"DTFS0001"
    header[8] = 1
    header[16:48] = hashlib.sha256(table).digest()
    header[480:] = hashlib.sha256(header[:480]).digest()
    image[1024:1536] = header
    image[11*512:19*512] = table
    start = (19+125*16)*512
    image[start:start+8192] = payload
    disk.write_bytes(image)
    with boot(folder, "qemu-system-x86_64", 6, files=True) as p:
        check(p, "stat full", "bytes 8192")
        check(p, "append full x", "file too large")
        check(p, "dump full 510", "fe ff 00 01")
        check(p, "cp full test", "saved to disk")
    # First free inode (1), alternate bank 1, exact copy of all sixteen sectors.
    data = disk.read_bytes()
    assert data[35*512:51*512] == payload
    assert data[start:start+8192] == payload
    print("PASS: 8192-byte copy and bounds")
    from upgrade_files import convert
    upgraded = convert(data)
    disk.write_bytes(upgraded)
    with boot(folder, "qemu-system-x86_64", 9, files=True) as p:
        check(p, "fs", "32 KiB/file")
        check(p, "dump full 510", "fe ff 00 01")
        check(p, "append full xyz", "saved to disk")
        check(p, "mv full larger", "saved to disk")
        check(p, "cat larger 8192", "xyz")
    with boot(folder, "qemu-system-x86_64", 10, files=True) as p:
        check(p, "stat larger", "bytes 8195")
        check(p, "dump test 510", "fe ff 00 01")
    print("PASS: V1 to V2 copy, dynamic allocation, rename, persistence")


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
        for key in "cat a ":
            keypress(p, "spc" if key==" " else key)
        from smoke import request
        request(p, "send-key", keys=[{"type":"qcode","data":"shift"},{"type":"qcode","data":"backslash"}],
                **{"hold-time":40})
        expect(p, "cat a |_", timeout=5)
        import time
        time.sleep(.1)
        for key in "upper":
            keypress(p, key)
        keypress(p, "ret")
        expect(p, "HELLOWORLD", timeout=5)
        print("PASS: shared file through upper filter")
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
        from smoke import program_ready
        check(p, "run view", "Shared /path or quit")
        program_ready(p)
        check(p, "/work/a", ": newer")
        program_ready(p)
        check(p, "", "end of file")
        program_ready(p)
        check(p, "/secret.key", "cannot open shared")
        program_ready(p)
        check(p, "quit", "Input: SHELL")
        print("PASS: ring-3 shared file open, read, EOF and ROM isolation")
        import re
        from smoke import screen
        check(p, "run recv", "Waiting for message")
        match = re.search(r"t([0-9]+): Waiting for message",screen(p))
        assert match, "could not identify receiver"
        tid = match[1]
        check(p, "ps " + tid, "recv")
        check(p, "kill " + tid, "ended thread " + tid)
        check(p, "ps " + tid, "no live user processes")
    # The Windows builder supplies a digest, never a local credential.
    import runpy
    from monitor import events
    log = folder / "serial2.log"
    rows = events(log)
    assert any(kind==13 and thread==int(tid) for _,_,kind,thread,_ in rows), "receiver was not reaped"
    print("PASS: QEMU process listing, kill and reap")
    digest = BOOT.with_name("view.sha256")
    if digest.exists():
        raw=log.read_bytes()
        lines=raw[:raw.rfind(b"\n")+1].decode("ascii").splitlines()
        records=list(runpy.run_path("check-images.py")["launches"](lines))
        assert any(caps==545 and sha==digest.read_text().strip() for _,caps,sha in records)
        print("PASS: viewer measurement and manifest match Windows build")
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
    full_file(folder, disk)


def _home_files(path):
    from upgrade_files import parse, SIZE
    volume = path.read_bytes()[:SIZE]
    try:
        _, table, data = max((entry for i in (0,1) if (entry := parse(volume,i))),key=lambda item:item[0])
    except ValueError:
        return {}  # A guest commit may be between the table and header writes.
    return {bytes(table[i*64+8:i*64+8+table[i*64+3]]).decode("ascii"): payload
            for i,payload in data.items() if table[i*64+1]==0}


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

    binary=b"DevilTalk-download"+bytes(range(256))*18
    class Web(socketserver.StreamRequestHandler):
        def handle(self):
            self.request.settimeout(5)
            first = self.rfile.readline()
            while self.rfile.readline() not in (b"", b"\r\n"):
                pass
            if first == b"GET /html HTTP/1.0\r\n":
                page=b'<h1>Native test</h1><a href="/blob">Binary file</a>'
                self.wfile.write(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n"%len(page)+page)
            if first == b"GET /blob HTTP/1.0\r\n":
                self.wfile.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                for part in (binary[:1200],binary[1200:]):
                    self.wfile.write(b"%x\r\n"%len(part)+part+b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
            if first == b"GET /test HTTP/1.0\r\n":
                self.wfile.write(b"HTTP/1.0 200 OK\r\nContent-Length: 12\r\n\r\nhttp-host-ok")

    local = ("127.0.0.1", 0)
    import ssl
    import subprocess
    from tls.roots import pack
    def cert(*args):
        subprocess.run(["openssl",*args],cwd=folder,check=True,stderr=subprocess.DEVNULL)
    cert("req","-x509","-newkey","rsa:2048","-nodes","-days","2","-subj","/CN=Temporary test root",
         "-addext","basicConstraints=critical,CA:TRUE","-keyout","ca.key","-out","ca.pem")
    cert("req","-newkey","rsa:2048","-nodes","-subj","/CN=host.qemu","-keyout","site.key","-out","site.csr")
    (folder/"ext").write_text("subjectAltName=DNS:host.qemu\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
    cert("x509","-req","-days","2","-in","site.csr","-CA","ca.pem","-CAkey","ca.key",
         "-CAcreateserial","-out","site.pem","-extfile","ext")
    (folder/"roots.bin").write_bytes(pack([ssl.PEM_cert_to_DER_cert((folder/"ca.pem").read_text())]))
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(folder/"site.pem",folder/"site.key")
    secure=socketserver.TCPServer(local,Web)
    secure.socket=ctx.wrap_socket(secure.socket,server_side=True)
    tls_port=secure.server_address[1]
    threading.Thread(target=secure.serve_forever,daemon=True).start()
    with socketserver.UDPServer(local, Echo) as udp, socketserver.TCPServer(local, Web) as http:
        for server in (udp, http):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            (folder / "files.img").write_bytes(b"DT-FILES-V1-QEMU".ljust(1 << 20, b"\0"))
            homes = folder / "homes.img"
            homes.write_bytes(b"DT-ADMIN-V1-QEMU".ljust(1 << 20, b"\0") +
                              b"DT-STAFF-V1-QEMU".ljust(1 << 20, b"\0"))
            with boot(folder, "qemu-system-x86_64", 5, files=True, network=True) as p:
                check(p, "soc status", "Login required for SOC")
                check(p, "case info /other", "Login required for case")
                check(p, "shield mark", "Login required for Shield")
                check(p, "home", "login required for home")
                check(p, "wan", "RTL8139 off")
                check(p, "wan on", "operator only")
                check(p, "login", "enter passphrase")
                password = os.environ["GITHUB_RUN_ID"]
                for digit in password:
                    keypress(p, digit)
                expect(p, "*" * len(password), timeout=8)
                keypress(p, "ret")
                expect(p, "operator: 5 minute session", timeout=160)
                check(p, "shield verify", "Verified entries")
                check(p, "tamper", "log entry forged")
                check(p, "shield verify", "Broken chain at")
                check(p, "soc status", "Audit chain broken")
                check(p, "repair", "forged edit undone")
                check(p, "shield verify", "Verified entries")
                check(p, "shield alerts", "Invalid pointers")
                check(p, "mkdir docs", "saved to disk")
                check(p, "put docs/a before", "saved to disk")
                check(p, "shield mark", "Shared baseline saved")
                check(p, "put docs/a after", "saved to disk")
                check(p, "shield mark", "Reset before replacing")
                check(p, "shield check", "Changed 1")
                check(p, "shield diff 1", "Changed #1")
                expect(p, "/docs/a", timeout=4)
                check(p, "shield diff 1 0", "shield diff N")
                check(p, "rm docs/a", "saved to disk")
                check(p, "put other after", "saved to disk")
                check(p, "shield check", "Removed 1")
                expect(p, "Added 1", timeout=4)
                check(p, "shield diff 2", "Removed #2")
                expect(p, "/docs/a", timeout=4)
                check(p, "shield reset", "Baseline cleared")
                check(p, "shield check", "No baseline")
                check(p, "shield mark", "Shared baseline saved")
                print("PASS: Shield detects audit edits, changed files and path replacement")
                check(p, "get 10.0.2.2", "network disabled")
                check(p, "wan on", "RTL8139 on")
                check(p, "udp 10.0.2.2 0 bad", "invalid address")
                check(p, f"udp 10.0.2.2 {udp.server_address[1]} hello", "guest-to-host-ok")
                check(p, f"get 10.0.2.2 {http.server_address[1]} /test", "http-host-ok")
                check(p, f"https host.qemu {tls_port} /test", "http-host-ok")
                check(p, f"https gateway.qemu {tls_port} /test", "TLS certificate rejected")
                check(p, "shield net", "Network enabled")
                expect(p, "Received ", timeout=4)
                check(p, "shield recent", "FAILED")
                print("PASS: guest TLS verified a disposable CA and rejected a wrong hostname")
                check(p, "dhcp", "DHCP 10.0.2.")
                check(p, f"udp 10.0.2.2 {udp.server_address[1]} hello", "guest-to-host-ok")
                enter(p, f"udp 10.0.2.2 {udp.server_address[1]} silent")
                check(p, "whoami", "operator")
                check(p, "reply", "request pending")
                check(p, "wan off", "RTL8139 off")
                check(p, "wan on", "RTL8139 on")
                check(p, "reply", "no reply yet")
                check(p, "home", "operator home")
                check(p, "put test private", "saved to disk")
                check(p, "shield check", "Shared files match")
                check(p, "shared", "shared files")
                check(p, "cat test", "path not found")
                check(p, "home", "operator home")
                check(p, "cat test", "private")
                check(p, "case info /test", "path not found")
                check(p, "case info /other", "ASCII text")
                check(p, "case hex /other 1", "0001 66746572")
                check(p, "case hex /other 5", "End of file")
                check(p, "case hash /other", hashlib.sha256(b"after").hexdigest()[:24])
                check(p, "case time 0", "Retained chain verified")
                check(p, "case time 64", "Outside retained log")
                check(p, "case copy /other raw", "Evidence copied to home")
                check(p, "case copy /other raw", "Home name already exists")
                check(p, "case verify /other raw", "Evidence matches")
                check(p, "case verify /other test", "Evidence differs")
                check(p, "case report /other note", "Report saved to home")
                check(p, "cat note", "DevilTalk report v1")
                check(p, "shield save snap", "Baseline saved to home")
                check(p, "shield save snap", "Home name already exists")
                check(p, "shield reset", "Baseline cleared")
                check(p, "shield load raw", "Invalid saved baseline")
                check(p, "shield load snap", "Baseline loaded")
                check(p, "shield check", "Shared files match")
                print("PASS: case metadata, hex, digest, timeline, copy, verify and report")
                check(p, "shared", "shared files")
                check(p, "soc policy strict", "Detection strict")
                check(p, "soc lockdown on", "WAN locked")
                check(p, "wan on", "WAN locked by policy")
                check(p, "soc find auth 0", "TIDs 1")
                check(p, "soc find auth 256", "Bad search filter")
                check(p, "put gone recovered", "saved to disk")
                check(p, "case recover /gone found", "Path still exists")
                check(p, "rm gone", "saved to disk")
                original = (folder/"files.img").read_bytes()
                check(p, "case recover /gone found", "Recovered to home")
                check(p, "case recover /gone found", "Home name already exists")
                assert original == (folder/"files.img").read_bytes()
                from dfir import analyze
                assert analyze(original)[1]["/gone"] == _home_files(homes)["found"] == b"recovered"
                print("PASS: DFIR verified deleted bytes, preserved shared image and refused overwrite")
                check(p, "put suspect evidence", "saved to disk")
                check(p, "case recover /gone lost", "path not found")
                check(p, "soc hold /suspect", "Quarantined slot 1")
                check(p, "cat suspect", "path not found")
                check(p, "soc vault 1", "/suspect")
                check(p, "put suspect unrelated", "saved to disk")
                check(p, "soc free 1", "Restore name in use")
                check(p, "cat suspect", "unrelated")
                check(p, "rm suspect", "saved to disk")
                check(p, "soc free 1", "Shared file restored")
                check(p, "cat suspect", "evidence")
                # Simulate a reset between publishing a verified copy and unlinking the source.
                before_unlink = (folder/"files.img").read_bytes()
                check(p, "soc hold /suspect", "Quarantined slot 1")
                check(p, "put second preserved", "saved to disk")
                check(p, "soc hold /second", "Quarantined slot 2")
                check(p, "soc read", "Alerts marked read")
                check(p, "soc sync", "Incident database saved")
                print("PASS: SOC search, strict policy, WAN lock, quarantine and collision refusal")
                check(p, "logout", "guest: SECRET revoked")
                check(p, "shield check", "Login required for Shield")
                check(p, "cat test", "path not found")
                check(p, "wan", "RTL8139 off")
            assert homes.read_bytes()[35*512:35*512+7] == b"private"
            assert b"SHA-256 "+hashlib.sha256(b"after").hexdigest().encode() in homes.read_bytes()[:1<<20]
            (folder/"files.img").write_bytes(before_unlink)
            security = folder/"test.img"
            journal = bytearray(security.read_bytes())
            banks = [8*512, 11*512]
            assert all(journal[b:b+8]==b"DTSOC053" for b in banks)
            newest = max(banks, key=lambda b:int.from_bytes(journal[b+8:b+16],"little"))
            journal[newest+512+50] ^= 1  # damage only the newer payload
            journal[(16+65+1)*512] ^= 1  # isolated slot 2 payload damage
            security.write_bytes(journal)
            with boot(folder, "qemu-system-x86_64", 7, files=True, network=True) as p:
                check(p, "login analyst", "enter passphrase")
                for digit in password:
                    keypress(p, digit)
                expect(p, "*" * len(password), timeout=8)
                keypress(p, "ret")
                expect(p, "analyst: 5 minute session", timeout=160)
                check(p, "soc policy", "Detection strict")
                expect(p, "WAN locked", timeout=4)
                check(p, "soc policy standard", "Operator required")
                check(p, "soc lockdown off", "Operator required")
                check(p, "soc hold /other", "Operator required")
                check(p, "soc free 1", "Operator required")
                check(p, "case recover /second x", "Operator required")
                check(p, "shield load snap", "Home file missing")
                check(p, "case verify /other raw", "Home file missing")
                import struct
                header = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 64, 1)
                frame = bytearray(42)
                frame[12:15] = bytes.fromhex("080045")
                frame[17], frame[23], frame[39] = 28, 17, 8
                capture = header + struct.pack("<IIII", 10, 0, 42, 42) + frame
                for start in range(0, len(capture), 20):
                    check(p, "hex trace "+capture[start:start+20].hex(), "saved to disk")
                    if start == 0:
                        check(p, "case pcap /trace", "Short PCAP header")
                check(p, "case info /trace", "Classic PCAP")
                check(p, "case pcap /trace", "IPv4 UDP 1")
                expect(p, "Frames 1 Bytes 42", timeout=4)
                check(p, "rm trace", "saved to disk")
                print("PASS: isolated role storage and offline PCAP analysis")
                check(p, "shield verify", "Verified entries")
                check(p, "shield mark", "Shared baseline saved")
                check(p, "shield check", "Shared files match")
                check(p, "home", "analyst home")
                check(p, "cat test", "path not found")
                check(p, "put test staff", "saved to disk")
                check(p, "soc status", "Active incidents")
                check(p, "soc export duty.txt", "SOC report saved to home")
                check(p, "soc export duty.txt", "Home name already exists")
            image = homes.read_bytes()
            assert image[35*512:35*512+7] == b"private"
            start = (1 << 20) + 35*512
            assert image[start:start+5] == b"staff"
            from export_soc import reports, export
            assert b"Role Analyst" in reports(image, "analyst")["duty.txt"]
            assert "duty.txt" not in reports(image, "operator")
            print("PASS: SOC analyst report and role separation")
            print("PASS: persistent separate operator and analyst homes")
            from graphics_smoke import Desktop, pixel, save_png
            from test_workbench import large_fixture
            from dfir_bridge import Desk, serve, file_hash
            import socket as local_socket
            import threading as workers
            external = folder/"host.img"
            expected_hash = large_fixture(external)
            desk = Desk(external,folder/"lab",raw=True)
            listener = local_socket.socket(local_socket.AF_UNIX)
            listener.bind(str(folder/"dfir.sock"))
            listener.listen(1)
            def bridge():
                with listener.accept()[0] as endpoint, endpoint.makefile("rwb") as pipe:
                    serve(desk,pipe,pipe)
            workers.Thread(target=bridge,daemon=True).start()
            with listener, boot(folder, "qemu-system-x86_64", 8, files=True, network=True, allow_restart=True, dfir=True) as p:
                check(p, "login", "enter passphrase")
                for digit in password:
                    keypress(p, digit)
                expect(p, "*" * len(password), timeout=8)
                keypress(p, "ret")
                expect(p, "operator: 5 minute session", timeout=160)
                check(p, "soc policy", "Detection strict")
                check(p, "wan on", "WAN locked by policy")
                check(p, "soc lockdown off", "WAN lock cleared")
                check(p, "soc policy standard", "Detection standard")
                check(p, "soc free 2", "Vault digest mismatch")
                check(p, "cat second", "path not found")
                check(p, "soc free 1", "Shared file restored")
                check(p, "cat suspect", "evidence")
                check(p, "rm suspect", "saved to disk")
                check(p, "soc vault 1", "Empty slot")
                print("PASS: SOC older bank fallback, analyst restrictions, corrupt slot refusal and interrupted unlink recovery")
                check(p, "shield load snap", "Baseline loaded")
                check(p, "shield check", "Shared files match")
                check(p, "case verify /other raw", "Evidence matches")
                check(p, "shield reset", "Baseline cleared")
                print("PASS: saved baseline and evidence survive reboot")
                check(p, "wan on", "RTL8139 on")
                check(p, f"udp 10.0.2.2 {udp.server_address[1]} hello", "guest-to-host-ok")
                enter(p, "desk")
                screen = Desktop(p, folder)
                screen.at(254, 186, 0x62EED3)
                keypress(p, "o")
                screen.at(64, 82, 0x61DBED)
                import time
                def soc_tab(index, name):
                    if index:
                        screen.click(116 + index*112, 134)
                    screen.at(78 + index*112, 122, 0x62EED3)
                    screen.move(932, 90)
                    time.sleep(.3)
                    save_png(screen.grab(), "soc-" + name)
                soc_tab(0, "overview")
                soc_tab(1, "traffic")
                soc_tab(2, "processes")
                soc_tab(3, "evidence")
                screen.at(82, 266, 0x080F1C)
                screen.click(853, 566)
                screen.wait("exact SOC exhibit copy", lambda f: any(
                    value == b"after" for key,value in _home_files(homes).items() if key.startswith("copy-")))
                soc_tab(4, "incidents")
                screen.click(141, 565)
                screen.at(68, 236, 0x62EED3)
                screen.click(320, 565)
                time.sleep(.4)
                screen.click(320, 565)
                screen.move(920, 540)
                time.sleep(.4)
                save_png(screen.grab(), "soc-triage")
                screen.click(863, 625)
                screen.wait("saved SOC investigation", lambda f: b"Manual review | Resolved by Operator" in homes.read_bytes()[:1<<20])
                soc_tab(5, "timeline")
                screen.click(144, 565)
                screen.click(675, 565)
                screen.click(211, 250)
                screen.move(930, 90)
                save_png(screen.grab(), "soc-pivot")
                soc_tab(6, "alerts")
                screen.click(140, 565)
                screen.move(931, 88)
                save_png(screen.grab(), "soc-read")
                soc_tab(7,"dfir")
                screen.click(140,509)
                screen.click(855,509)
                screen.click(855,509)
                screen.wait("recovered last deletion to operator home",lambda f: any(
                    value==b"evidence" for key,value in _home_files(homes).items() if key.startswith("found-")))
                screen.move(930,90)
                save_png(screen.grab(),"dfir-guest")
                def work(action,x,y,confirm=False):
                    screen.click(x,y)
                    if confirm:
                        screen.click(x,y)
                    screen.wait(action,lambda f: desk.events and desk.events[-1]["action"]==action
                                and pixel(f,68,243)==0x62EED3,timeout=30)
                    time.sleep(.35)
                    screen.move(930,90)
                    save_png(screen.grab(),"dfir-"+action)
                work("scan",322,509)
                work("recover",855,509,True)
                assert file_hash(desk.root/"exhibit-000002.bin")==expected_hash
                work("verify",322,563)
                work("report",680,563)
                desk.verify()
                print("PASS: DFIR desktop native recovery, host scan, 40 MiB recovery, verification and report",flush=True)
                screen.click(960, 82)
                screen.at(254, 186, 0x62EED3)
                print("PASS: SOC tabs, evidence copy, incident creation, assignment, resolution and report")
                keypress(p, "a")
                screen.at(447, 204, 0x67DFAF)
                screen.click(800, 245)
                screen.at(460, 515, 0x62EED3)
                screen.at(855, 429, 0xFF907D)
                screen.click(500, 518)
                screen.at(855, 429, 0x62EED3)
                screen.click(756, 518)
                save_png(screen.at(855, 429, 0x62EED3), "shield")
                screen.click(800, 245)
                screen.at(447, 515, 0x121E30)
                print("PASS: graphical Shield mark, check and return to events")
                keypress(p, "w")
                screen.at(188, 115, 0x9ED49B)
                for c in f"10.0.2.2 {http.server_address[1]} /test":
                    keypress(p, {" ": "spc", ".": "dot", "/": "slash"}.get(c,c))
                keypress(p, "ret")
                response = screen.wait("HTTP body in Web", lambda f: any(
                    pixel(f,x,y)==0xF1F5FD for x in range(192,312) for y in range(252,270)))
                save_png(response, "web")
                print("PASS: graphical HTTP reader received local response")
                # Use the production loopback handler, replacing only the public HTTPS sites.
                from unittest.mock import patch
                import web_bridge as bridge
                import json
                from graphics_smoke import MINT
                def fixture(host, path):
                    if host == bridge.WIKI and path.startswith("/w/api.php?"):
                        return "application/json", json.dumps({"query": {"search": [
                            {"title": "Rust", "snippet": "Programming language"}]}})
                    if host == bridge.WIKI and path == "/wiki/Rust":
                        return "text/html", "<h1>Rust article</h1><p>Example text</p>"
                    if host == "html.duckduckgo.com":
                        return "text/html", '<a class="result__a" href="https://example.org/">Rust</a>'
                    raise AssertionError((host, path))

                def painted(y, color):
                    return lambda f: any(pixel(f, x, row) == color for row in range(y, y+18)
                                         for x in range(192, 297))

                # No bridge is running. Type a real HTTPS address, open a
                # relative link, download it and check raw on-disk bytes.
                from smoke import request
                import time
                screen.click(390,225)
                for key in f"https://host.qemu:{tls_port}/html":
                    if key==":":
                        request(p,"send-key",keys=[{"type":"qcode","data":k} for k in ("shift","semicolon")],**{"hold-time":45})
                        time.sleep(.18)
                    else:
                        keypress(p,{".":"dot","/":"slash"}.get(key,key))
                keypress(p,"ret")
                screen.wait("verified native TLS",painted(579,MINT))
                screen.wait("relative link",painted(270,MINT))
                screen.click(235,278)
                screen.wait("chunked binary preview",lambda f: painted(252,0xF1F5FD)(f) and not painted(270,MINT)(f) and painted(579,MINT)(f))
                screen.click(550,568)
                completed=screen.wait("saved binary download",lambda f: binary in (folder/"files.img").read_bytes() and painted(287,MINT)(f))
                save_png(completed,"downloads")
                print("PASS: native browser HTTPS, relative link, chunk decoding and exact binary download")
                screen.click(653,567)
                with bridge.HTTPServer(("127.0.0.1", bridge.PORT), bridge.Handler) as helper, \
                        patch.object(bridge, "fetch", side_effect=fixture) as calls:
                    helper.allowed = bridge.DEFAULTS
                    threading.Thread(target=helper.serve_forever, daemon=True).start()
                    try:
                        screen.click(390, 225)  # clear
                        for ch in "rust":
                            keypress(p, ch)
                        screen.click(706, 225)  # Wiki
                        screen.wait("clickable Wikipedia title", painted(306, MINT))
                        screen.click(235, 314)
                        screen.wait("opened article", lambda f: calls.call_count >= 2 and
                                    painted(270, 0xF1F5FD)(f) and not painted(306, MINT)(f))
                        screen.click(462, 225)  # star
                        screen.click(198, 225)  # back
                        screen.wait("back to search", painted(306, MINT))
                        screen.click(460, 153)  # tab 2
                        screen.click(538, 225)  # saved
                        screen.wait("bookmark", painted(252, MINT))
                        screen.click(390, 225)
                        for ch in "rust":
                            keypress(p, ch)
                        screen.click(800, 225)
                        screen.wait("web search", lambda f: calls.call_count >= 4 and painted(288, MINT)(f))
                        screen.click(260, 153)
                        screen.wait("preserved first tab", painted(306, MINT))
                        screen.click(245, 225)
                        screen.wait("forward", lambda f: calls.call_count >= 5 and painted(270, 0xF1F5FD)(f))
                        screen.click(309, 225)
                        screen.wait("reload", lambda f: calls.call_count >= 6 and painted(270, 0xF1F5FD)(f))
                        print("PASS: Web search, wiki link, back, saved, tab, forward and reload")
                    finally:
                        helper.shutdown()

                # Only the disposable CI guest. Confirm a warm reset through
                # a fresh VGA banner and login, then verify ACPI power off.
                from smoke import keyboard_ready
                import time
                screen.click(800, 18)
                screen.at(622, 130, 0x203047)
                screen.click(875, 142)
                screen.button(True)
                time.sleep(1)
                screen.button(False)
                expect(p, "shell ready", timeout=45)
                keyboard_ready(p)
                check(p, "wan", "RTL8139 off")
                check(p, "login", "enter passphrase")
                for digit in password:
                    keypress(p, digit)
                expect(p, "*" * len(password), timeout=8)
                keypress(p, "ret")
                expect(p, "operator: 5 minute session", timeout=160)
                check(p, "soc export reboot.txt", "SOC report saved to home")
                assert b"Manual review | Resolved by Operator" in reports(homes.read_bytes(),"operator")["reboot.txt"]
                print("PASS: SOC resolved incident survived warm reset")
                enter(p, "desk")
                screen.at(254, 186, 0x62EED3)
                screen.click(800, 18)
                screen.at(622, 130, 0x203047)
                screen.click(702, 142)
                screen.button(True)
                assert p.wait(timeout=12) == 0
                print("PASS: operator restart, fresh login and ACPI shutdown")
            image = homes.read_bytes()
            found = reports(image, "operator")
            name = next(key for key in found if key.startswith("soc-"))
            destination = folder / "investigation.txt"
            digest = export(image, "operator", name, destination)
            record = destination.read_bytes()
            assert digest == hashlib.sha256(record).hexdigest()
            assert b"Manual review | Resolved by Operator" in record
            assert b"Last inspected shared path /other" in record
            assert hashlib.sha256(b"after").hexdigest().encode() in record
            assert b"RX 0 bytes" not in record and b"TX 0 bytes" not in record
            print("PASS: SOC offline export matches selected digest, network counters and resolved incident")
        finally:
            secure.shutdown()
            secure.server_close()
            udp.shutdown()
            http.shutdown()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "boot.bin").write_bytes(BOOT.read_bytes())
        (root / "test.img").write_bytes(TAG.ljust(1 << 20, b"\0"))
        if sys.argv[1:] == ["--network-ci"]:
            network(root)
            import store_smoke
            store_smoke.exercise(root)
        else:
            filesystem(root)
