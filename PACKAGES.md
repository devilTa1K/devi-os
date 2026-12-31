# Devil Store and DPM

Devil Store installs native x86-64 DevilTalk graphical and console programs into the operator home. The catalog comes from the host when QEMU starts. Installation, launch, updates and removal happen inside the running guest. Neither a network connection nor the Web helper is required.

## First launch on Windows

Close QEMU before upgrading. Run from the existing repository in PowerShell.

```powershell
git switch deviltalk/m1-process-audit
git pull --ff-only origin deviltalk/m1-process-audit
if (!(Test-Path .\src\auth_config.rs)) { .\setup-auth.ps1 }
.\run-disk.ps1 -Network -LargeFiles -AllowRestart
```

This builds the Store-enabled kernel once. On subsequent launches use the saved boot image.

```powershell
.\run-disk.ps1 -SkipBuild -Network -LargeFiles -AllowRestart
```

Omit `-SkipBuild` when updating the kernel. The launcher needs Python 3.9 or newer to assemble the catalog. Keep the same homes image. Back up `deviltalk-homes.img` with QEMU stopped before experimenting with storage.

## Install an app

Run `login` and enter the local operator passphrase at the masked prompt. Type `store` or select **Start → Devil Store**. In Workspace, D opens the Store. Type to filter by name. Choose **Install** and then **Open**. Console input goes to the running app in Terminal. Escape cancels a pending read. Start shows up to eight installed shortcuts. Reopen the Store from the dock. **Installed** shows installed packages. Click **Remove**, then **Confirm** within five seconds to delete one.

| App | Try entering | Expected output |
|---|---|---|
| upper | hello | HELLO |
| reverse | hello | olleh |
| count | one two | 07 chars / 02 words |

The equivalent Terminal workflow is below. Wait for the app prompt before typing hello.

```text
dpm search upp
dpm install upper
dpm list
dpm verify upper
run upper
hello
dpm update upper
dpm remove upper
```

Use `dpm run NAME` or `run NAME`. Lists show four rows. Try `dpm list 4` or `dpm search e 4` for more. A star marks an installed app. An exclamation mark indicates a blocked entry. The available version must be higher for an update. Close a graphical app before updating or removing it. Running console programs can finish.

## Add your own app without rebuilding DevilTalk

The input must be a trusted ELF64 little-endian x86-64 ET_EXEC program for this OS. Ordinary Windows or Linux binaries use incompatible APIs. Use a new lowercase name, up to 15 characters. The names of built-in programs are reserved. Version numbers range from 1 through 9999.

For a local exercise, package the demo ELF under another name. From PowerShell on Windows, with the VM closed, run the following.

```powershell
python -c "from pathlib import Path; Path('target/shout.elf').write_bytes(Path('store/upper-1.dapp').read_bytes()[32:])"
python .\dpm.py pack shout 1 target\shout.elf target\shout.dapp --input
python .\dpm.py approve target\shout.dapp
.\run-disk.ps1 -SkipBuild -LargeFiles
```

In the guest sign in, then run `dpm install shout` and `run shout`. To update, repeat with a higher version and a new ELF, restart QEMU with `-SkipBuild` and run `dpm update shout`. The host catalog refreshes when QEMU starts. The guest skips packages that fail ELF validation. You can install any number of its available apps without restarting. The three console programs have their source and linker script in `store/`. Rebuild with `sh store/build.sh` on x86-64 Linux with GCC, binutils and Python. Compiler versions can change the hashes. Review any rebuilt binaries before updating the corresponding pins.

## Limits and trust

- A package is a 32-byte header plus at most 8160 bytes of ELF. Header fields use little-endian format `<8sI16sI` for magic `DTDAPP01`, version, zero-padded name and capability mask. The guest validates segment bounds, entry point, page counts and W^X using its normal ELF loader.
- Choose console output (1), console output and foreground line input (33), or window and app document (1024). The app starts in ring 3 with a private address space. The launch audit includes the image hash and capability mask. Keep the exact approved packages for `python check-images.py serial.log` to verify exported launches. The console ABI uses int 0x80 with rax 6 for write, 8 for line input and 7 for exit. rdi holds the buffer address or exit status. rsi holds the byte count. See `store/apps.c`.
- The launcher accepts up to 16 available apps and 128 approved version hashes. It sends the local catalog and SHA-256 approval list through QEMU fw_cfg. Approved packages are stored as NAME.dapp in the operator home. Keep the approval entries for installed versions, even if their source file is removed. Packages with unknown hashes cannot run. Avoid manually renaming or editing these files.
- Only approve code you trust. Approval pins exact bytes. There is no third-party publisher signature verification, online repository or automatic download. Anyone controlling the host or approval files controls trust. The private home is unencrypted. The shared Files editor does not manage installed programs.
- A missing catalog, missing operator disk, invalid ELF or invalid approval blocks execution. Operator sessions expire. Log in again when needed. The existing per-boot process limit applies.

## Checks

Run `python -m unittest -v test_dpm` for local packaging checks. The network CI job also uses disposable QEMU disks, a disposable login and the same kernel for installation, execution, offline relaunch, version changes, damaged packages, graphical installation and removal. Never use CI credentials or CI disks for your personal VM.

## Graphical packages

Build the kernel once for the window service. After that you can add approved graphical packages without a kernel rebuild. Log in, open Devil Store, type `devil`, then install and open either app. Launch from Store, Start, or the graphical Terminal. Reopening a running package brings its existing window forward. Use Running to restore minimized windows. Two graphical packages can run together.

- **Devil Code** edits a single ASCII scratch buffer of up to 7,900 bytes. Click to position the cursor or use the arrows, Enter, Tab and Backspace. Top and End jump across the document. The editor highlights basic punctuation, comments, strings and numbers. It has no compiler or project directory.
- **Devil Paint** provides a 112 × 64 canvas at 6× zoom. Select one of eight colors, click the brush size to cycle through three widths, then drag. Erase paints white. Undo restores the previous stroke or clear.

Use Save before logout or session expiry. The window close button offers Save, Discard and Cancel for modified documents. Saved documents remain in the operator home as `devil-code.gui` and `devil-paint.gui` after reboot or package removal. Unsaved edits are lost on session expiry, forced shutdown or process termination. These are app-specific binary files. Keep them intact. See the [graphical SDK](sdk/README.md) to build your own.
