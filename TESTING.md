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

The launcher builds 14 user programs and a BIOS kernel image. It creates a 1 MiB file named deviltalk-notes.img only if absent. Run it from one QEMU instance at a time. Typing `disk` should report `notes: IDE persistent`. An unexpected disk label or unreadable state disables writes. If that happens, close QEMU and preserve the file for inspection. Never connect a physical disk to this driver.

For a disposable session without persistence, run `.\build-user.ps1` followed by `cargo run`. In this mode notes disappear on reboot. The two modes do not synchronize. QEMU replaces serial.log when it starts, so save useful captures before rebooting.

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
| `logout` | Return to guest, drop SECRET and reset the loopback rule. |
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

Credentials are compiled as hashes. Do not publish your local kernel image, ISO, generated credential files, notes image or serial captures. The CI build uses temporary placeholders.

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
