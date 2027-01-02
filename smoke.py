"""Boot a disposable QEMU disk twice, then test fallback and refusal.

Run with Python 3.9+ after cargo bootimage --features notes-disk.
The user's real notes image is never opened.
"""
import argparse
import contextlib
import hashlib
import json
import re
from pathlib import Path
import subprocess
import tempfile
import time

BOOT = Path("target/x86_64-deviltalk/debug/bootimage-deviltalk.bin")
TAG = b"DT-NOTES-V1-QEMU"


def snapshot(block, sector):
    if len(block) != 512 or block[:8] != b"DTNOTE01":
        return None
    if hashlib.sha256(block[:480]).digest() != block[480:]:
        return None
    generation = int.from_bytes(block[8:16], "little")
    if generation == 0 or generation % 2 + 1 != sector:
        return None
    notes = []
    for offset in range(16, 400, 64):
        n = block[offset]
        payload = block[offset + 1:offset + n + 1]
        if n > 63 or any(c < 32 or c > 126 for c in payload):
            return None
        notes.append(payload)
    return generation, notes


def request(proc, command, **args):
    proc.stdin.write(json.dumps({"execute": command, "arguments": args}) + "\n")
    proc.stdin.flush()
    for line in proc.stdout:
        obj = json.loads(line)
        if "error" in obj:
            raise RuntimeError(obj["error"])
        if "return" in obj:
            return obj["return"]
    raise RuntimeError("QEMU quit unexpectedly")


def screen(proc):
    dump = request(proc, "human-monitor-command",
                   **{"command-line": "xp /2000hx 0xb8000"})
    words = [int(v, 16) for row in dump.splitlines() if ":" in row
             for v in row.split(":", 1)[1].split() if v.startswith("0x")]
    return "\n".join("".join(chr(v & 255) for v in words[i:i+80])
                     for i in range(0, len(words), 80))


def expect(proc, text, timeout=100):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        display = screen(proc)
        if text in display:
            return display
        time.sleep(.25)
    raise AssertionError(f"Missing {text!r}\n{display}")


def keypress(proc, key):
    request(proc, "send-key", keys=[{"type": "qcode", "data": key}],
            **{"hold-time": 40})
    time.sleep(.12)


def keyboard_ready(proc):
    # The shell draws its banner before the executor polls the keyboard task.
    # A harmless Backspace on the empty input line is acknowledged by the
    # guest counter. Never retry a submitted command.
    expect(proc, "Input: SHELL")
    for _ in range(12):
        keypress(proc, "backspace")
        display = screen(proc)
        if re.search(r"Keys: shell +[1-9]", display):
            return
        time.sleep(.35)
    raise AssertionError(f"No keyboard acknowledgement\n{display}")


def program_ready(proc, saved=0):
    # Enter gives the keyboard back to the shell. A drawing or disk operation
    # can take more than one scheduling quantum before the next read_line.
    end = time.monotonic() + 20
    while time.monotonic() < end:
        display = screen(proc)
        rows = display.split("\n")
        if ("Input: PROGRAM" in display and len(rows) > 22 and
                rows[22][2:5] == "< _" and display.count(": saved") >= saved):
            return
        time.sleep(.12)
    raise AssertionError(f"Program did not request a fresh line\n{display}")


def enter(proc, line):
    for c in line:
        keypress(proc, {" ": "spc", "-": "minus", "/": "slash", ".": "dot"}.get(c, c))
    # Check the actual input row, not a prior command's output.
    end = time.monotonic() + 4
    while time.monotonic() < end:
        display = screen(proc)
        rows = display.split("\n")
        if len(rows) > 22 and rows[22][4:].startswith(line + "_"):
            keypress(proc, "ret")
            time.sleep(.6)
            return
        time.sleep(.1)
    raise AssertionError(f"Unconfirmed input {line!r}\n{display}")


@contextlib.contextmanager
def boot(folder, exe, number, optical=False, files=False, network=False, allow_restart=False, catalog=False, media=False, dfir=False, native=False):
    medium = (["-boot", "d", "-cdrom", "deviltalk.iso"] if optical else
              ["-drive", "format=raw,if=ide,index=0,snapshot=on,file=boot.bin"])
    with subprocess.Popen([exe, "-machine", "pc,pcspk-audiodev=aud" if media else "pc", "-cpu", "max", "-smp", "1",
                           "-display", "none", "-vga", "std", "-nic", "user,model=rtl8139" if network else "none", "-qmp", "stdio", *([] if allow_restart else ["-no-reboot"]),
                           "-serial", f"file:serial{number}.log",
                           *(["-serial","unix:dfir.sock","-fw_cfg","name=opt/deviltalk/dfir,string=1"] if dfir else []),
                           *(["-fw_cfg","name=opt/deviltalk/fat58,string=1",
                              "-drive","format=raw,if=ide,index=2,snapshot=on,file=source.img",
                              "-drive","format=raw,if=ide,index=3,file=output.img"] if native else []),
                           *medium,
                           *(["-audiodev","wav,id=aud,path=capture.wav,out.frequency=48000",
                              "-device","AC97,audiodev=aud","-fw_cfg","name=opt/deviltalk/media,file=sample.avi"] if media else []),
                           *(["-fw_cfg","name=opt/deviltalk/roots,file=roots.bin"] if network and (folder/"roots.bin").exists() else []),
                           *(["-fw_cfg", "name=opt/deviltalk/apps,file=apps.cat"] if catalog else []),
                           *(["-drive", "format=raw,if=ide,index=3,file=homes.img"] if network else []),
                           *(["-drive", "format=raw,if=ide,index=2,file=files.img"] if files else []),
                           "-drive", "format=raw,if=ide,index=1,file=test.img"],
                          cwd=folder, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True, encoding="utf-8") as proc:
        try:
            if "QMP" not in json.loads(proc.stdout.readline()):
                raise RuntimeError("No QMP greeting")
            request(proc, "qmp_capabilities")
            expect(proc, "shell ready")
            keyboard_ready(proc)
            print(f"Boot {number}: keyboard ready", flush=True)
            if not optical:
                enter(proc, "disk")
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


def smoke(exe):
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "boot.bin").write_bytes(BOOT.read_bytes())
        disk = folder / "test.img"
        disk.write_bytes(TAG.ljust(1024 * 1024, b"\0"))
        with boot(folder, exe, 1) as p:
            expect(p, "IDE persistent")
            enter(p, "whoami")
            expect(p, "guest")
            enter(p, "tamper")
            expect(p, "operator only")
            enter(p, "log")
            rows = screen(p).splitlines()[17:21]
            assert any("LOGIN" in r[26:53] for r in rows), rows
            print("PASS: log shows the rejected guest command")
            keypress(p, "up")
            expect(p, "> log_", timeout=5)
            keypress(p, "down")
            expect(p, "> _", timeout=5)
            for key in ("u","p","t","tab"):
                keypress(p, key)
            expect(p, "> uptime_", timeout=5)
            keypress(p, "ret")
            time.sleep(.6)
            assert "ticks:" in screen(p).splitlines()[17][26:53]
            print("PASS: command history, draft restore and Tab completion")
            enter(p, "net local")
            expect(p, "packet dropped")
            enter(p, "textdesk")
            expect(p, "WORKSPACE")
            for key, title in [("2", "Threads started"), ("3", "RECENT AUDIT"), ("1", "APPLICATIONS")]:
                request(p, "send-key", keys=[{"type": "qcode", "data": key}])
                expect(p, title)
            request(p, "send-key", keys=[{"type": "qcode", "data": "c"}])
            expect(p, "calc: 6")
            program_ready(p)
            enter(p, "50-8")
            expect(p, ": 42")
            program_ready(p)
            enter(p, "quit")
            expect(p, "Input: SHELL")
            enter(p, "run send")
            expect(p, "Message (")
            program_ready(p)
            enter(p, "parcel")
            expect(p, "queued")
            enter(p, "run recv")
            expect(p, ": parcel")
            enter(p, "run recv")
            expect(p, "Waiting for message", timeout=5)
            enter(p, "run send")
            program_ready(p)
            enter(p, "second")
            expect(p, ": second", timeout=10)
            print("PASS: sleeping receiver resumes on a session message")
            enter(p, "run notes")
            expect(p, "1..6 read")
            program_ready(p)
            enter(p, "1 alpha")
            program_ready(p, saved=1)
            enter(p, "1 beta")
            program_ready(p, saved=2)
            enter(p, "quit")
            expect(p, "Input: SHELL")
        data = bytearray(disk.read_bytes())
        assert snapshot(data[512:1024], 1)[1][0] == b"beta"
        assert snapshot(data[1024:1536], 2)[1][0] == b"alpha"
        for boot_id, expected in [(2, "beta"), (3, "alpha")]:
            with boot(folder, exe, boot_id) as p:
                expect(p, "IDE persistent")
                enter(p, "cat note1")
                expect(p, expected)
                enter(p, "run notes")
                expect(p, "1..6 read")
                program_ready(p)
                enter(p, "1")
                expect(p, ": " + expected)
            data[512 * (boot_id - 1) + 17] ^= 1
            disk.write_bytes(data)
        with boot(folder, exe, 4) as p:
            expect(p, "writes off")
            enter(p, "run notes")
            expect(p, "1..6 read")
            program_ready(p)
            enter(p, "1 refuse")
            expect(p, "save failed")
        assert disk.read_bytes() == data
        print("PASS: desktop, arithmetic, IPC, reboot, fallback, corrupt disk refusal", flush=True)
        from make_iso import build
        (folder / "deviltalk.iso").write_bytes(build(BOOT.read_bytes()))
        with boot(folder, exe, 5, optical=True) as p:
            enter(p, "apps")
            expect(p, "echo calc notes")
        print("PASS: BIOS ISO boot")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    smoke(parser.parse_args().qemu)
