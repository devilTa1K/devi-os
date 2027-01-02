"""Exercise real QEMU PS/2 events and inspect the emulated VGA scanout."""
from pathlib import Path
import argparse
import ast
import struct
import tempfile
import time
import zlib

from smoke import BOOT, TAG, boot, enter, keypress, request, snapshot

W, H = 1024, 768
OUT = Path("target/desktop-tests")
MINT, SALMON, GOLD, BORDER = 0x62EED3, 0xFF907D, 0xFFCD75, 0x47617A


def save_png(pixels, name):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    data = b"".join(b"\0" + pixels[i:i+3*W] for i in range(0, len(pixels), 3*W))
    header = struct.pack(">IIBBBBB", W, H, 8, 2, 0, 0, 0)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header)
    png += chunk(b"IDAT", zlib.compress(data)) + chunk(b"IEND", b"")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / (name + ".png")).write_bytes(png)


def pixel(pixels, x, y):
    pos = 3 * (y * W + x)
    return int.from_bytes(pixels[pos:pos+3], "big")


def pointer(pixels):
    # Only the pointer uses this outline and pure white fill.
    start = 0
    while True:
        pos = pixels.find(b"\x06\x10\x1b", start)
        if pos < 0:
            return None
        start = pos + 1
        if pos % 3:
            continue
        y, x = divmod(pos // 3, W)
        # At the right edge the arrow's outer pixels can be off-screen.
        # Check the full visible shaft plus the remaining interior instead.
        if (x+5 >= W and y+19 < H and
                all(pixel(pixels,x,y+j)==0x06101B for j in range(20)) and
                all(pixel(pixels,x+i,y+7)==0xFFFFFF for i in range(1,W-x))):
            return x, y
        if (x + 5 < W and y + 12 < H and
                pixel(pixels, x+1, y+2) == 0x06101B and
                pixel(pixels, x+2, y+6) == 0xFFFFFF and
                pixel(pixels, x+4, y+6) == 0x06101B and
                pixel(pixels, x+5, y+12) == 0xFFFFFF):
            return x, y


def shows_result(frame, digits):
    # Compare opaque glyph pixels with the kernel bitmap at the display edge.
    # No kernel debug channel is used to infer the calculator result.
    font = Path("src/font.rs").read_text().splitlines()[2:97]
    for col, ch in enumerate(digits):
        rows = ast.literal_eval(font[ord(ch)-32].strip().rstrip(","))
        left = 566 + 302 - (len(digits)-col)*10
        for j, row in enumerate(rows):
            for i in range(10):
                opaque = ((row >> (2*i)) & 3) == 3
                if (pixel(frame, left+i, 184+j) == 0xF1F5FD) != opaque:
                    return False
    return True


class Desktop:
    def __init__(self, proc, folder):
        self.proc, self.folder = proc, folder

    def grab(self):
        request(self.proc, "screendump", filename="screen.ppm")
        image = (self.folder / "screen.ppm").read_bytes()
        magic, size, scale, data = image.split(b"\n", 3)
        if (magic, size, scale) != (b"P6", b"1024 768", b"255"):
            return b""
        assert len(data) == 3 * W * H
        return data

    def wait(self, description, test, timeout=20):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            frame = self.grab()
            if frame and test(frame):
                return frame
            time.sleep(.15)
        if frame:
            save_png(frame, "failure")
        raise AssertionError(f"Timeout waiting for {description}, pointer {pointer(frame)}")

    def at(self, x, y, color):
        return self.wait(f"pixel {x},{y} = {color:06x}", lambda f: pixel(f, x, y) == color)

    def move(self, x, y):
        current = pointer(self.wait("pointer", pointer))
        for _ in range(30):
            dx, dy = x-current[0], y-current[1]
            if dx == dy == 0:
                return
            # Avoid QEMU PS/2 saturation. Measure movement instead of assuming
            # a particular QMP scaling factor or an arbitrary sleep interval.
            events = [{"type": "rel", "data": {"axis": axis, "value": max(-60, min(60, delta))}}
                      for axis, delta in (("x", dx), ("y", dy)) if delta]
            request(self.proc, "input-send-event", events=events)
            frame = self.wait("pointer motion", lambda f: pointer(f) not in (current, None))
            current = pointer(frame)
        raise AssertionError(f"Pointer stopped at {current}, wanted {(x,y)}")

    def button(self, down, which="left"):
        event = {"type": "btn", "data": {"down": down, "button": which}}
        request(self.proc, "input-send-event", events=[event])
        time.sleep(.1)

    def click(self, x, y, which="left"):
        self.move(x, y)
        self.button(True, which)
        self.button(False, which)

    def drag(self, x, y, dx, dy):
        self.move(x, y)
        self.button(True)
        self.move(x+dx, y+dy)
        self.button(False)


def smoke(exe):
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "boot.bin").write_bytes(BOOT.read_bytes())
        disk = folder / "test.img"
        disk.write_bytes(TAG.ljust(1024 * 1024, b"\0"))
        files = folder / "files.img"
        files.write_bytes(b"DT-FILES-V1-QEMU".ljust(1 << 20, b"\0"))
        with boot(folder, exe, "GUI", files=True) as p:
            enter(p, "desk")
            screen = Desktop(p, folder)
            screen.at(254, 186, MINT)
            save_png(screen.wait("cursor", pointer), "workspace")
            screen.click(685, 293)
            screen.at(588, 136, SALMON)
            print("PASS: PS/2 motion and launcher click")
            for x, y in ((765, 375), (838, 316), (619, 316), (765, 493)):
                screen.click(x, y)  # 6 * 7 =
            screen.wait("graphical result 42", lambda f: shows_result(f, "42"))
            print("PASS: graphical keypad computes 6 * 7 = 42")
            screen.drag(672, 138, -160, -28)
            screen.at(428, 108, SALMON)
            screen.drag(722, 506, 60, 60)
            screen.at(791, 300, BORDER)
            screen.click(738, 108)
            screen.at(34, 68, SALMON)
            screen.click(958, 68)
            screen.at(428, 108, SALMON)
            screen.click(705, 108)
            screen.at(254, 186, MINT)
            screen.click(433, 723)
            screen.at(428, 108, SALMON)
            screen.click(770, 108)
            screen.at(254, 186, MINT)
            print("PASS: drag, resize, maximize, restore, minimize, dock, close")
            screen.click(356, 723)
            screen.at(152, 167, GOLD)
            for key in "mouse":
                keypress(p, key)
            screen.click(660, 420)
            screen.move(840, 440)
            screen.click(840, 440, "right")
            screen.at(254, 186, MINT)
            keypress(p, "esc")
            screen.at(118, 107, 0x89BBFF)
            # Time QMP key submission to visible changes in Terminal row 22.
            # Include screenshot overhead and avoid treating this as host FPS.
            def input_pixels(frame):
                return b"".join(frame[(y*W+152)*3:(y*W+222)*3] for y in range(533,551))
            samples = []
            empty = input_pixels(screen.grab())
            for key in ["l", "o", "g", "backspace", "backspace", "backspace"] * 5:
                before = input_pixels(screen.grab())
                start = time.monotonic()
                request(p, "send-key", keys=[{"type": "qcode", "data": key}], **{"hold-time": 25})
                while input_pixels(screen.grab()) == before:
                    if time.monotonic() - start > 4:
                        raise AssertionError("Terminal failed to display " + key)
                    time.sleep(.01)
                samples.append(round(1000*(time.monotonic()-start)))
                time.sleep(.05)
            print("PASS: terminal key to visible update in ms", samples[:6])
            print("Terminal 30 keys in ms, median / p95 / max",
                  (sorted(samples)[14]+sorted(samples)[15])/2, sorted(samples)[28], max(samples))
            screen.wait("input row restored", lambda f: input_pixels(f)==empty)
            # Move the pointer while editing. Confirm its backing pixels are
            # restored after both key presses and periodic clock updates.
            screen.move(165, 537)
            keypress(p, "x")
            screen.move(290, 537)
            screen.wait("typed character under cursor", lambda f: input_pixels(f)!=empty)
            keypress(p, "backspace")
            time.sleep(.8)
            screen.wait("no cursor or glyph trail", lambda f: input_pixels(f)==empty)
            print("PASS: cursor restoration across terminal and clock updates")
            screen.click(512, 723)
            save_png(screen.at(122, 118, 0xB4A1FF), "windows")
            screen.click(420, 423)
            screen.at(135, 207, 0x203047)
            screen.click(668, 723)
            screen.at(214, 132, 0xF7BB67)
            screen.click(358, 184)
            for ch in "demo":
                keypress(p, ch)
            keypress(p, "ret")
            screen.at(222, 241, 0x09121F)
            for ch in "hello":
                keypress(p, ch)
            screen.click(263, 183)
            screen.wait("editor saved", lambda f: files.read_bytes()[19*512:19*512+5] == b"hello")
            saved = screen.wait("editor clean", lambda f: pixel(f, 562, 216) != 0xFFCD75 and
                                any(pixel(f, x, y) == MINT for x in range(216, 273) for y in range(559, 577)))
            save_png(saved, "files")
            screen.click(746, 723)
            screen.at(272, 160, 0x90DFED)
            screen.click(358, 254)
            screen.at(5, 500, 0x132338)
            save_png(screen.grab(), "settings")
            print("PASS: process list, file editor write and low-detail mode")
            screen.click(320, 405)
            screen.at(5, 500, 0xE9EFF7)
            screen.click(320, 405)
            screen.at(5, 500, 0x132338)
            screen.click(324, 462)
            screen.at(5, 37, ((7*244 + 33*12)//256 << 16 | (51*244 + 151*12)//256 << 8 | (71*244 + 133*12)//256))
            for key in ("g", "f", "f", "0", "0", "0", "0", "ret"):
                keypress(p, key)
            screen.at(5, 37, ((80*244 + 255*12)//256)<<16)
            screen.click(68, 20)
            screen.at(20, 140, 0x121E30)
            screen.click(124, 463)
            screen.at(188, 115, 0x9ED49B)
            screen.click(925, 18)
            screen.at(640, 102, 0x121E30)
            screen.click(800, 18)
            screen.at(622, 130, 0x203047)
            screen.click(702, 142)
            screen.at(622, 130, 0x203047)
            screen.click(524, 16)
            screen.at(447, 110, 0x121E30)
            screen.click(660, 18)
            screen.at(618, 118, 0x121E30)
            print("PASS: theme, wallpaper, Start, Web, calendar, guest power guard, alerts, running apps")
        block = snapshot(disk.read_bytes()[1024:1536], 2)
        assert block and block[1][0] == b"mouse", block
        print("PASS: note typed and saved to disk, right-click, Esc, system window")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    args = parser.parse_args()
    smoke(args.qemu)
    from media_smoke import exercise
    exercise(args.qemu)
