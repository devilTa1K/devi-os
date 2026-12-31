"""Run after the normal CI network checks, using fresh disposable home volumes."""
import hashlib
import os
from pathlib import Path
import shutil

import dpm
from smoke import boot, enter, expect, keypress, program_ready
from graphics_smoke import Desktop, MINT, save_png


def check(p, cmd, answer):
    enter(p, cmd)
    expect(p, answer, timeout=10)
    print("PASS:", cmd, "->", answer)


def login(p):
    check(p, "login", "enter passphrase")
    secret = os.environ["GITHUB_RUN_ID"]
    for c in secret:
        keypress(p, c)
    expect(p, "*"*len(secret), timeout=8)
    keypress(p, "ret")
    expect(p, "operator: 5 minute session", timeout=160)


def transform(p, name, source, expected):
    enter(p, "run " + name)
    program_ready(p)
    enter(p, source)
    expect(p, ": " + expected, timeout=10)
    expect(p, "Input: SHELL", timeout=10)
    print("PASS: installed ELF", name, "->", expected)


def exercise(folder):
    kernel = folder / "boot.bin"
    before = hashlib.sha256(kernel.read_bytes()).digest()
    homes = folder / "homes.img"
    homes.write_bytes(b"DT-ADMIN-V1-QEMU".ljust(1 << 20,b"\0") +
                      b"DT-STAFF-V1-QEMU".ljust(1 << 20,b"\0"))
    cat = folder / "apps.cat"
    shutil.copytree(dpm.ROOT / "store", folder / "store")
    # A pinned but malformed ELF cannot be installed or hide the valid apps.
    bad = bytearray((folder / "store/upper-1.dapp").read_bytes()[32:])
    bad[24:32] = bytes(8)  # entry outside executable code
    rejected = folder / "invalid.dapp"
    rejected.write_bytes(dpm.pack("invalid", 1, bytes(bad)))
    dpm.approve(rejected, folder)
    cat.write_bytes(dpm.catalog(folder))

    def launch(n):
        return boot(folder, "qemu-system-x86_64", n, files=True, network=True, catalog=True)

    with launch(9) as p:
        check(p, "dpm install upper", "operator only")
        login(p)
        check(p, "dpm search upp", "upper")
        check(p, "dpm install calc", "invalid app name")
        check(p, "dpm install missing", "not in catalog")
        check(p, "dpm install invalid", "not in catalog")
        check(p, "dpm install upper", "installed")
        check(p, "dpm install upper", "already installed")
        check(p, "dpm update upper", "already current")
        check(p, "dpm verify upper", "verified")
        transform(p, "upper", "hello", "HELLO")
        check(p, "dpm install reverse", "installed")
        transform(p, "reverse", "hello", "olleh")
        check(p, "dpm list", "upper")
        check(p, "logout", "guest: SECRET revoked")
        check(p, "dpm run upper", "operator only")

    # Withdraw both v1 source packages, retaining their approvals. A new
    # explicitly approved build has different behavior for the update test.
    for name in ("upper", "reverse"):
        (folder / "store" / (name+"-1.dapp")).unlink()
    reverse = (dpm.ROOT / "store/reverse-1.dapp").read_bytes()[32:]
    new = folder / "upgrade.dapp"
    new.write_bytes(dpm.pack("upper", 2, reverse, True))
    dpm.approve(new, folder)
    cat.write_bytes(dpm.catalog(folder))
    with launch(10) as p:
        login(p)
        transform(p, "upper", "boot", "BOOT")
        transform(p, "reverse", "boot", "toob")
        check(p, "dpm update upper", "updated")
        transform(p, "upper", "boot", "toob")
        check(p, "dpm remove upper", "removed")
        check(p, "dpm run upper", "not installed")
        check(p, "home", "operator home")
        check(p, "hex reverse.dapp ff", "saved to disk")
        check(p, "dpm run reverse", "unapproved package")
        check(p, "put reverse.dapp broken", "saved to disk")
        check(p, "dpm run reverse", "bad package header")
        check(p, "shared", "shared files")
        enter(p, "desk")
        ui = Desktop(p, folder)
        ui.at(254,186,MINT)
        ui.click(68,20)
        ui.click(115,516)  # tenth Start item
        ui.at(177,105,0xFFB78C)
        for key in "count":
            keypress(p,key)
        ui.at(194,225,0xFFCD75)
        ui.click(774,235)  # install
        ui.at(194,225,MINT)
        save_png(ui.grab(), "store")
        ui.click(774,235)  # open the installed app in Terminal
        ui.at(118,107,0x89BBFF)
        keypress(p,"esc")
        print("PASS: Start > Devil Store > filter > install > open")

    with launch(11) as p:
        login(p)
        check(p, "dpm run upper", "not installed")
        transform(p, "count", "one two", "07 chars / 02 words")
        enter(p, "store")
        ui=Desktop(p,folder)
        ui.at(177,105,0xFFB78C)
        ui.click(68,20)
        ui.at(332,119,MINT)
        ui.click(400,119)
        ui.at(118,107,0x89BBFF)
        keypress(p,"esc")
        ui.click(902,723)
        ui.at(177,105,0xFFB78C)
        print("PASS: installed Start shortcut opens in Terminal")
        ui.click(666,234)
        ui.at(629,230,0xFF907D)
        ui.click(666,234)
        ui.at(194,225,0xFFCD75)
        print("PASS: graphical removal requires confirmation")
    with launch(12) as p:
        login(p)
        check(p, "dpm run count", "not installed")
        check(p, "dpm run reverse", "bad package header")
        graphical(p,folder,True)
    with launch(13) as p:
        login(p)
        graphical(p,folder,False)
    assert hashlib.sha256(kernel.read_bytes()).digest()==before
    print("PASS: unchanged kernel across install, launch, update, tampering, reboot and removal")


def graphical(p,folder,install):
    from graphics_smoke import pixel
    enter(p,"store")
    ui=Desktop(p,folder)
    ui.at(177,105,0xFFB78C)
    for key in "devil":
        keypress(p,key)
    if install:
        ui.at(194,225,0xFFCD75)
        ui.click(774,235)
        ui.at(194,225,MINT)
        ui.click(774,309)
    ui.at(194,299,MINT)
    ui.click(774,235)
    ui.at(162,98,0x78DFFF)
    ui.at(154,570,MINT)
    if install:
        for key in "abc":
            keypress(p,key)
        ui.at(242,172,MINT)  # caret at column four
        ui.at(154,570,0xFFCD75)
        ui.click(862,98)
        ui.at(272,299,MINT)  # dirty close dialog
        ui.click(630,370)    # cancel
        ui.click(818,142)
        ui.at(154,570,MINT)
    else:
        ui.click(290,142)    # End
        ui.at(242,172,MINT)
    frame=ui.grab()
    assert any(pixel(frame,x,y)==0xEAF1FF for x in range(214,240) for y in range(171,189))
    save_png(frame,"devil-code")
    ui.click(862,98)
    ui.at(177,105,0xFFB78C)
    ui.click(774,309)
    ui.at(162,98,0x78DFFF)
    if install:
        ui.at(330,280,0xF6F8FC)
        ui.click(244,142)  # red
        ui.drag(300,280,66,0)
        ui.at(330,280,0xE95268)
        ui.click(730,142)  # clear
        ui.at(330,280,0xF6F8FC)
        ui.click(643,142)  # undo
        ui.at(330,280,0xE95268)
        ui.at(154,570,0xFFCD75)
        ui.click(818,142)
    ui.at(154,570,MINT)
    save_png(ui.at(330,280,0xE95268),"devil-paint")
    print("PASS: Devil Code and Devil Paint", "install / edit / save" if install else "cold boot reload")
