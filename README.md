# DevilTalk (devi-os)

A small, security-first hobby operating system written in Rust for x86_64, running in QEMU.

It is a learning and portfolio project, not production-grade. The focus is on isolation and auditability: user programs run in ring 3 in their own address spaces, every privileged action goes through capability-checked syscalls, and everything important is recorded in a tamper-evident audit log.

Start with [Windows setup and the QEMU checklist](TESTING.md). For a persistent boot, run `.\run-disk.ps1` after first-time authentication setup. Type `desk` at the shell to start the graphical desktop. Use `textdesk` before entering graphics for the legacy text launcher.

Try the [new desktop walkthrough](TESTING.md#try-the-new-desktop). For optional dynamic storage and networking, run `.\run-disk.ps1 -LargeFiles -Network`. The first conversion preserves V1. Later V1 and V2 writes are independent.

## Phase 5.8 Standalone FAT32 recovery

Use `.\\run-native.ps1 -Source .\\partition.img` with an offline FAT32 partition copy. Log in as operator and run `dfir`. The Rust guest scans deleted root entries and copies a selected contiguous file to a separate disk without a Python worker. [Native recovery instructions and limits](TESTING.md#standalone-fat32-recovery).

## Phase 5.7 Graphical DFIR

Log in and run `dfir` or open SOC tab 8. Use Guest scan for the last shared deletion. For an external raw partition, run `.\\run-disk.ps1 -Dfir .\\partition.img -DfirRaw` and select Host scan. See [the workbench guide](TESTING.md#graphical-dfir) for large-file recovery, reports and custody.

## Phase 5.6 Whole-drive analysis

Use `python drive.py disk.img --layout` to inventory GPT or MBR partitions. The [whole-drive guide](TESTING.md#whole-drive-analysis) covers verified imaging, Linux read-only devices, credentialed LUKS and BitLocker access, and recovery of fragmented files.

## Phase 5.5 Offline filesystem recovery

Use `python dfir.py inspect partition.img` on a raw FAT32, NTFS or ext4 partition copy. [Recovery limits and commands](TESTING.md#offline-partition-recovery) cover candidate selection, evidence extraction and report verification.

## Phase 5.4 Digital forensics

Use `case recover /lost found` as operator immediately after a shared-file deletion. For an investigation, shut down QEMU and use [the offline DFIR guide](TESTING.md#digital-forensics) to inspect a V1 or V2 image, record custody, recover verified files and generate a report. Only the last two filesystem generations are retained.

## Phase 5.3 Security Operations Center

Sign in as operator or analyst and run `soc`. From Workspace press **O** or use the cyan icon at the left end of the dock. Review guest traffic, running processes, shared evidence and rule-based alerts. Investigate bursts in Timeline, check your role's Alerts and export a report before restarting. With the labeled notes disk, cases and policies persist across boots. Operators can lock WAN access and quarantine shared files. The [SOC guide](TESTING.md#security-operations-center) covers thresholds, incident handling and offline export to Windows.

## Phase 5.1 digital forensics

After login, try `case help` in Terminal. Inspect shared bytes, identify signatures, summarize saved Ethernet captures and review retained events. In a disk session, save evidence copies, reports and Shield snapshots to your own home. See [the case walkthrough](TESTING.md#digital-forensics).

## Shield security toolkit

Run `login` or `login analyst`. In `desk`, press **A** from Workspace and select **Shield** in Audit. Mark a shared-file baseline, check for changes and view recent security events and network activity. In Terminal, try `shield help`. See [the Shield walkthrough](TESTING.md#shield-security-toolkit) for scope and limits.

## Media

Start with `.\run-disk.ps1 -Audio`, type `desk`, then press **M**. Open a BMP, PCM WAV or raw AVI from Files, or attach one file up to 4 MiB with `-Media`. See [playback and controls](TESTING.md#media-and-sound).

## Devil Store

[Install native apps without rebuilding the kernel](PACKAGES.md). Log in as operator and type `store`, or try `dpm install upper` followed by `run upper`. The local catalog includes upper, reverse, count, Devil Code 2 and Devil Paint 2. [Optional signed sync](PACKAGES.md#optional-signed-store-sync) adds Memo. Build graphical packages with the [window SDK](sdk/README.md).

## Desktop

![QEMU capture of the DevilTalk launcher and dock](docs/workspace.png)

[Files](docs/files.png) · [Settings](docs/settings.png) · [Web](docs/web.png) · [System and Terminal](docs/windows.png)

These unedited QEMU screenshots come from the automated graphical tests.

The QEMU Standard VGA desktop runs at 1024 × 768 with a PS/2 mouse. Right-click for the workspace menu, click the dock to switch windows, drag a title bar to move a window, and pull its lower-right grip to resize it. Press Esc to focus Terminal. See the [desktop walkthrough](TESTING.md#graphical-desktop) for keyboard shortcuts and the QEMU screen test.

The twelve built-in windows are Workspace, Terminal, Notes, Calculator, System, Audit, Files, Settings, Web, Devil Store, Media and SOC. Files edits shared text. Settings controls wallpapers, light mode and the pointer. Web supports three tabs, session bookmarks, history, [native HTTPS, downloads](TESTING.md#native-https-and-downloads) and [optional host-assisted search](TESTING.md#search-and-https-text-previews). Direct guest HTTP is unencrypted. System shows CPU and RAM estimates and live processes. [Desktop controls](TESTING.md#desktop-controls) include Start, Running, Alerts, calendar and QEMU power actions. These are kernel UI components. Terminal still launches the isolated ring-3 programs with `run <name>`. The graphics driver exposes no user-mode framebuffer. The bitmap font is derived from DejaVu Sans Mono and carries its [own license](FONT-LICENSE.txt).

## What works today

**Kernel basics**
- Bare-metal boot in QEMU, VGA text output and a 32-bit pixel framebuffer
- IDT, CPU exceptions, double-fault handler on its own stack
- PIC, timer, keyboard and IRQ12 mouse packets
- Paging, frame allocator, kernel heap
- Async tasks and preemptive round-robin threads

**Security features**
- Ring 3 user mode with capability-checked syscalls; fault handlers kill hostile apps
- NX, W^X user pages, non-executable heap
- SMEP and SMAP
- Guard pages under kernel stacks
- Syscall filtering with one-way narrowing
- Per-process address spaces (own page tables, shared kernel half, W^X from the first mapping)
- SHA-256 hash-chained audit log, with a serial export and a host-side verifier (`verify-audit.ps1`) and a rule-based explainer (`explain-audit.ps1`)
- Capability-gated RAM files; shell with audited grants protected by a passphrase (masked input, lockout, audited failures)
- Log-read syscall with validated user pointers

**User programs and console**
- Separately built Rust user programs, run from the shell, with `SYS_WRITE` and validated user pointers
- ELF validation and segment loading with W^X permissions
- Line input, exit, foreground keyboard control, process listing and memory reclamation
- Embedded program manifests and SHA-256 launch measurements
- 15 programs including a calculator, notes, a read-only ring-3 file viewer and audit review
- Session-scoped IPC with bounded waits, command history, Tab completion and file filters
- [Shared directory tree](TESTING.md#shared-filesystem), text and binary files, recovery on reboot, optional 32 KiB files and private role volumes
- [Opt-in QEMU networking](TESTING.md#external-networking) with an RTL8139 driver, asynchronous smoltcp IPv4, DHCP, DNS, UDP and HTTP over TCP
- Guest, optional analyst and operator sessions, plus a local IPv4/UDP echo test
- Graphical desktop, text fallback, host audit monitor and experimental BIOS ISO builder

See [ROADMAP.md](ROADMAP.md) for the full plan and the known limits.

## Build and run

Windows with PowerShell is the setup this project is developed on.

**Requirements**
- Rust nightly (pinned by `rust-toolchain.toml`)
- `rustup component add rust-src llvm-tools-preview`
- `cargo install bootimage`
- QEMU (`qemu-system-x86_64`) on your `PATH`

**Steps**

```powershell
.\setup-auth.ps1     # once: creates src\auth_config.rs (gitignored) with the shell passphrase hash
.\build-user.ps1     # builds the user programs the kernel embeds
cargo run            # builds the kernel and boots it in QEMU
```

QEMU writes the serial output (including the audit export) to `serial.log`.

## Known limits

This is a learning project and has real limitations, listed honestly in the roadmap. A few examples:

- The reaper recycles process frames and stacks, but each thread consumes one of 250 IDs until reboot
- Ring-0 code can rewrite the log and its hash chain in RAM; the host verifier only catches that for history it already received
- The 64-entry RAM log resets on reboot. The disk launcher archives prior serial output on the host
- The shell runs in ring 0. Operator diagnostics can deliberately corrupt logs or halt the guest. Notes and the graphical file editor are shared. Home disks are unencrypted.

## Check processes and launches

1. Type `run echo`, press Esc to return to the shell, then use `ps`. Each row shows the thread ID, program name and decimal capability mask. Mask 1 permits printing and 33 adds input. The label `boot` marks isolated boot demos. Follow the displayed `ps <id>` prompt for another page.
2. Use `kill <id>` on the echo thread. Check `ps`, `threads`, and `mem2` after reaping. Run `leaktest` on a fresh boot without other interactive programs.
3. Run `run hello` and `run helloelf` to exercise both image formats. Use `login` and then `export`. On Windows run `.\verify-audit.ps1`, `.\explain-audit.ps1` and optionally `python check-images.py serial.log` (Python 3.9+). Use the exact build artifacts from this boot. Run `python -m unittest test_images` for synthetic log tests.

The manifest in `src/programs.rs` supplies capabilities. The launcher checks the exact capability mask for each program. Notes, SEND, RECEIVE and AUDIT_READ are granted separately. Each successful manifest launch emits START with its capability mask, then DT1 kinds 14 through 17 with four big-endian words of the complete file digest. This consumes five slots in the 64-entry ring. Boot demos emit only START. The Python checker compares observed measurements to local ELF and BIN files and checks the live chain. It cannot prove all launches were recorded, authenticate the host files or detect an omitted suffix. Use the PowerShell verifier for re-exports.

## Next steps

Further work includes thread ID reuse, general account registration, writable application file handles and TLS 1.3. See [ROADMAP.md](ROADMAP.md).

## Contributing

Issues and feedback are welcome, especially on the security model and the audit log design. Look for issues labeled `good first issue`.

## License

[MIT](LICENSE)
