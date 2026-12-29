# DevilTalk on Windows

Run PowerShell in the repository root. Use a local path without spaces for the linker script. Install Rust nightly with rustup, QEMU with qemu-system-x86_64 on PATH and Python 3.9+ for host checks. Keep the laptop on AC power for the first Rust build.

## First boot

```powershell
git fetch origin
git switch deviltalk/m1-process-audit
git pull --ff-only origin deviltalk/m1-process-audit
rustup component add rust-src llvm-tools-preview
cargo install bootimage --version 0.10.3
if (!(Test-Path .\src\auth_config.rs)) { .\setup-auth.ps1 }
.\run-disk.ps1
```

## Shared filesystem

The launcher opens two dedicated 1 MiB raw images. It creates missing files and refuses unexpected sizes or labels. Use one QEMU instance at a time and keep backups with QEMU closed. Never attach a physical drive. Type `disk` for the six legacy notes in `deviltalk-notes.img` and `fs` for the separate directory tree in `deviltalk-files.img`. Expect `files: IDE persistent`. A disk build with a missing or invalid files volume reports `files offline`. Preserve the image for inspection if this happens.

Try these commands in the console or the desktop Terminal.

```text
mkdir projects
cd projects
put readme hello
append readme  world
cp readme backup
mv backup /saved
hex data.bin 0001feff
dump data.bin
ls
pwd
```

Reboot and try `cat /projects/readme` and `cat /saved`. Both should print `hello world`. The extra space after the filename in the append example is intentional. Use `stat /saved` to see the length. Use `touch` to create an empty file, `rm` for a file and `rmdir` for an empty directory. `cd` alone returns to root. Copy requires a file. Move accepts files or directories. Both require an unused destination name.

- `fshelp` lists commands. Names are case sensitive, 1–24 ASCII letters, digits, dots, underscores or hyphens. Paths support `/`, `.` and `..`. Shell input is limited to 64 characters per command.
- `ls . 4` skips four entries. `cat file 108`, `dump file 36` and `pwd 108` skip bytes. `put` replaces data, `append` adds text and `hex` appends hexadecimal byte pairs. Use `dump` to see nonprintable bytes.
- The tree allows 63 entries total, each file up to 8192 bytes. The console shares these across sessions. Ring-3 applications still use the existing APIs. `lsrom` lists built-in files. Use explicit paths like `./note1` or `./readme.txt` for names that otherwise invoke the legacy shell commands.
- Disk mode uses the secondary IDE master. Sector 0 holds the label, 1–2 hold the generation headers, 3–18 hold two inode tables and 19–2034 hold two extents per inode. The guest flushes and verifies new data and metadata before publishing the header. Boot selects the newest intact generation. The checksums detect corruption but cannot authenticate a disk. Deleting files does not securely erase their contents.

For a disposable session, run `.\build-user.ps1` followed by `cargo run`. In this mode notes and files disappear on reboot. QEMU replaces serial.log at startup, so save useful captures before rebooting.

## External networking

Start `.\run-disk.ps1 -Network` to attach a QEMU RTL8139 adapter with user-mode NAT. Without the switch the launcher uses `-nic none`. Networking starts disabled even with the adapter attached. Use only trusted test services. NAT can reach host services, and HTTP, DNS and UDP here are unencrypted.

To test locally, start a separate PowerShell in an empty temporary directory.

```powershell
Set-Content -Encoding ascii test.txt 'hello from Windows'
python -m http.server 8080 --bind 127.0.0.1
```

In the guest, enter `login`, provide your local operator passphrase and wait for the session message (software emulation can take over a minute). Then try the following.

```text
wan on
get 10.0.2.2 8080 /test.txt
wan
wan off
logout
```

Look for HTTP status 200, the text and increasing packet counters. Stop the host server with Ctrl+C. The guest uses fixed IPv4 10.0.2.15/24, gateway and host alias 10.0.2.2, and DNS proxy 10.0.2.3. Use `resolve HOST` for a DNS A lookup, `get HOST [PORT] [/path]` for an HTTP/1.0 preview and `udp HOST PORT MESSAGE` for one request and reply. Each request occupies the shell for up to about eight seconds. HTTP reads up to 4096 bytes including headers and displays up to 81 body bytes. There is no TLS, redirect handling, DHCP, inbound server or user-program socket API. The separate `net local` test stays inside the kernel.

Logout or an expired session disables further external requests. File commits and network results record event codes in the audit chain without filenames or payloads. The general files and notes are shared. Keep private data out of both.

After a disk build, `python integration_smoke.py` tests disposable images, recovery, refusal and full-size binary copies. GitHub Actions also boots a CI-only image and exchanges UDP and HTTP with local runner services through NAT. CI uses the public run ID for its disposable test login. Never deploy a CI image or use that credential for your own build.

## In the guest

Wait for the shell to become ready. Enter one command at a time. When an application owns the keyboard, its input indicator says PROGRAM. Press Esc to return control to the shell.

| Try | Expected behavior |
|---|---|
| `desk` or `gui` | Open the graphical workspace. Esc focuses Terminal. |
| `textdesk` | Before graphics mode, use the text launcher. 1 opens Apps, 2 System, 3 Audit. Space refreshes. Esc returns to the console. |
| Apps then C, or `run calc` | Enter `-6 * -7` for 42, then `1/0` for an error. Type `quit`. The calculator accepts two signed integers with +, -, *, / or %. |
| `run notes` | Type `1 buy rice`, then `1`, then `quit`. Slots 1 through 6 hold printable ASCII. Use `del 1` to clear a test slot. |
| `cat note1` | Read the same text from the shell. After a persistent reboot, check it again. `put note1 some text` writes a slot and `rm note1` clears it. |
| `run send`, then `run recv` | Enter one message after the sender prompt. The receiver consumes the oldest message and displays the sender ID. Capacity is eight messages of at most 63 bytes each. |
| `run hello`, then `ps` | Find the hello thread, following the next-page prompt if needed. Use `kill 23` only if 23 is the hello ID you observed. Check `threads` and `mem2` after cleanup. |
| `whoami`, then `tamper` as guest | The guest command should be refused. Do not run the demo as operator on a log you want to keep. |
| `net local` | The default loopback firewall drops the message. |
| `login` | Enter the operator passphrase at the masked prompt. Try `net allow`, `net local`, `net` and `net deny`. Local UDP echo is fixed to 127.0.0.1 port 7000. No NIC or external traffic is involved. |
| `run review`, then `export` | Show up to four alerts from the most recent 32 audit records and export the current audit ring. These require an active operator or analyst session. |
| `logout` | Return to guest, drop SECRET and disable both network paths. |
| `leaktest` | On a fresh boot after tick 2700, with no interactive programs, exercise 40 exit and fault cycles. This uses thread IDs. |

The guest, analyst and operator share one console, six note slots and a mailbox. Never put secrets there. Clearing a note does not securely erase the old disk copy. The built-in `notes.txt` demo is separate from `note1` through `note6`.

## Graphical desktop

Launch with `.\run-disk.ps1` or the regular `cargo run` command. Both use QEMU Standard VGA. For a manual QEMU invocation, use `-machine pc -vga std -smp 1` with the default PS/2 devices. If QEMU captures the mouse, use its input-release shortcut shown in the window title. Do not add a USB tablet to this configuration.

1. At the shell, type `desk`. Look for the workspace menu, top status bar, white pointer and six dock icons. A machine without a supported framebuffer falls back to the text launcher. If mouse initialization fails, the top bar reports keyboard mode.
2. Left-click **Calculator**, then try `6 * 7 =` with the buttons. C clears the display. The calculator handles a single signed integer operation at a time. Try dividing by zero.
3. Drag the title bar, pull the bottom-right grip, then try the minimize, maximize/restore and close controls from left to right. Click a dock icon to raise or restore a window. Click the active icon to minimize it. A right-click anywhere brings Workspace forward.
4. Open **Notes**, select a test slot, type up to 63 printable ASCII characters and press Enter or click Save. Revert reloads the stored version. A dirty note must be saved or reverted before closing or switching slots. Check storage mode in the window. Only disk mode persists between boots.
5. Open **System** for live counters or **Audit** for the same recent-event summary available on the console. Press Esc to bring Terminal forward. Run `cat note1` to check slot 1. A second Esc inside Terminal retains the normal shell behavior of cancelling program input. A masked passphrase prompt takes priority over desktop controls.

From Workspace, System or Audit, use H for Home, T for Terminal, C for Calculator, N for Notes, S for System and A for Audit. In Terminal type `desk` again to return to the menu. Graphics remains active until reboot. Closing the Terminal window hides the shared shell without killing its foreground process.

### Graphics regression test

After the disk-mode build, close the VM and run `python graphics_smoke.py` from the project root. It boots a temporary copy with a disposable disk, sends QMP relative movement and button events, reads QEMU screen captures, checks window geometry and checks the saved note directly on the temporary disk. PNGs are written to `target/desktop-tests/`. The regular `python smoke.py` test continues to exercise the original text launcher and ISO boot.

## Optional analyst account

Close QEMU. Run `.\setup-auth.ps1 -Analyst` with a different long random passphrase, rebuild, and type `login analyst`. The analyst can review and export audit events. Operator-only diagnostics and firewall policy changes remain blocked. Login and SECRET grants share the three-failure cooldown. Enter `logout` to change roles. Console sessions expire after approximately five minutes, checked at command entry. A standalone `grant secret` still uses the operator passphrase and must be revoked with `revoke secret` or `logout`.

Credentials are compiled as hashes. Do not publish your local kernel image, ISO, generated credential files, disk images or serial captures.

## Host checks

```powershell
python -m unittest discover -v
.\verify-audit.ps1
.\explain-audit.ps1
python check-images.py serial.log
python monitor.py serial.log --gui
```

Use the exact binaries that produced the log. The image checker needs at least one shell-launched application. The host monitor requires Tk for its optional GUI. It shows the newest 500 events. Without a baseline, flags are rule-based. To train its transition model, save a separate trusted capture before a new boot.

```powershell
Copy-Item serial.log trusted-boot.log
# Start another QEMU session before comparing the new capture.
python monitor.py serial.log --baseline trusted-boot.log --gui
```

A score of six bits or more marks an unusual event transition. The score depends on the chosen baseline. Benign new behavior can be flagged, and familiar malicious behavior can be missed. The monitor never blocks processes. It checks internal DT1 chain consistency, not the origin of the log. The PowerShell verifier also compares DT1R re-exports.

## Automated QEMU checks and local ISO

After a successful disk-mode build, close QEMU and run the following from the repository root.

```powershell
python smoke.py
python make_iso.py
qemu-system-x86_64 -machine pc -cpu max -m 128M -boot d -cdrom target/deviltalk.iso -nic none
```

The smoke test creates temporary disks and deliberately corrupts only those copies. It checks the launch menu, arithmetic, messaging, the last valid snapshot, refusal after both copies are damaged and ISO boot. ISO generation refuses to overwrite an existing file. To choose a different output, use `python make_iso.py --output target/deviltalk-test.iso`. The ISO uses ISOLINUX and MEMDISK for legacy BIOS boot. The first ISO build (including the smoke test) downloads the [Syslinux 6.03 archive](https://www.kernel.org/pub/linux/utils/boot/syslinux/syslinux-6.03.tar.xz) and verifies its SHA-256 before reading the three BIOS components. For offline use place the same archive in target/ first. The upstream Syslinux license applies to those components. Keep local test images private. With a notes-disk build and no notes drive, writes are disabled. Use QEMU only. No UEFI or physical installation is supported.
