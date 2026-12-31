"""End-to-end guest playback test. Only synthetic calibration data."""
import hashlib
import struct
import tempfile
import wave
from pathlib import Path

from graphics_smoke import Desktop, MINT, pixel, save_png
from smoke import BOOT, TAG, boot, enter, keypress


def chunk(tag, data):
    return tag + struct.pack("<I", len(data)) + data + bytes(len(data) % 2)


def dib(w, h):
    return struct.pack("<IiiHH6I", 40, w, h, 1, 24, 0, w*h*3, 0, 0, 0, 0)


def movie():
    def stream(kind, scale, rate, length, size, fmt):
        header = bytearray(56)
        header[:4] = kind
        struct.pack_into("<IIII", header, 20, scale, rate, 0, length)
        struct.pack_into("<I", header, 44, size)
        return chunk(b"LIST", b"strl"+chunk(b"strh", header)+chunk(b"strf", fmt))

    avih = struct.pack("<14I", 250000, 50000, 0, 0, 24, 0, 2, 7680, 64, 40, 0, 0, 0, 0)
    video = stream(b"vids", 1, 4, 24, 0, dib(64, 40))
    audio = stream(b"auds", 2, 16000, 48000, 2, struct.pack("<HHIIHH", 1, 1, 8000, 16000, 2, 16))
    headers = chunk(b"LIST", b"hdrl"+chunk(b"avih", avih)+video+audio)
    pulse = struct.pack("<16h", *([8000]*8 + [-8000]*8))*125
    frames = bytearray(b"movi")
    for i in range(24):
        color = 0xd65c5c if i < 4 else 0x4387df
        frames += chunk(b"00db", color.to_bytes(3, "little")*64*40)
        frames += chunk(b"01wb", pulse)
    return chunk(b"RIFF", b"AVI "+headers+chunk(b"LIST", frames))


def files_image():
    # A small BMP in the first inode of a legacy shared volume.
    data = struct.pack("<2sIII", b"BM", 102, 0, 54) + dib(4, 4) + b"\x36\xba\x75"*16
    table = bytearray(4096)
    table[64:72] = struct.pack("<BBBBHH", 1, 0, 0, 8, len(data), 0)
    table[72:80] = b"test.bmp"
    table[96:128] = hashlib.sha256(data).digest()
    header = bytearray(512)
    header[:9] = b"DTFS0001\x01"
    header[16:48] = hashlib.sha256(table).digest()
    header[480:] = hashlib.sha256(header[:480]).digest()
    image = bytearray(1 << 20)
    image[:16] = b"DT-FILES-V1-QEMU"
    image[1024:1536] = header
    image[11*512:19*512] = table
    image[19*512:19*512+len(data)] = data
    return image


def exercise(exe):
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder/"boot.bin").write_bytes(BOOT.read_bytes())
        (folder/"test.img").write_bytes(TAG.ljust(1 << 20, b"\0"))
        (folder/"files.img").write_bytes(files_image())
        (folder/"sample.avi").write_bytes(movie())
        with boot(folder, exe, "media", files=True, media=True) as p:
            enter(p, "desk")
            ui = Desktop(p, folder)
            ui.at(254, 186, MINT)
            keypress(p, "m")
            ui.at(154, 90, 0xff99bd)
            ui.at(512, 334, 0xd65c5c)
            ui.click(195, 557)
            ui.at(155, 547, MINT)
            save_png(ui.at(512, 334, 0x4387df), "media")
            ui.click(195, 557)
            ui.at(155, 547, 0x203047)
            ui.click(180, 520)
            ui.at(512, 334, 0xd65c5c)
            ui.click(411, 15)
            ui.at(601, 547, MINT)
            ui.click(122, 723)
            ui.wait("show desktop", lambda f: pixel(f, 154, 90) != 0xff99bd)
            ui.click(122, 723)
            ui.at(154, 90, 0xff99bd)
            ui.click(668, 723)
            ui.at(214, 132, 0xf7bb67)
            ui.click(336, 254)
            ui.at(154, 90, 0xff99bd)
            ui.at(512, 334, 0x75ba36)
            print("PASS: AVI frame change, pause, seek, mute, restore and Files BMP", flush=True)
        with wave.open(str(folder/"capture.wav"), "rb") as f:
            assert (f.getframerate(), f.getsampwidth(), f.getnchannels()) == (48000, 2, 2)
            raw = f.readframes(f.getnframes())
        samples = [v[0] for v in struct.iter_unpack("<hh", raw) if abs(v[0]) > 100]
        edges = sum(a < 0 < b for a, b in zip(samples, samples[1:]))
        assert len(samples) > 24000 and 470 < edges*48000/len(samples) < 530, (len(samples), edges)
        print("PASS: AC97 captured 500 Hz test signal across ring wrap", flush=True)


if __name__ == "__main__":
    exercise("qemu-system-x86_64")
