# DevilTalk on Windows

Run PowerShell in the repository root. Use a local path without spaces for the linker script. Install LLVM Clang, Rust nightly with rustup, QEMU with qemu-system-x86_64 on PATH and Python 3.9+ for host checks. Keep the laptop on AC power for the first Rust build.

See [Devil Store](PACKAGES.md) for installation instructions, the local approval workflow and package tests.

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

## Try the new desktop

After your first setup, close any running VM and use PowerShell in the checkout.

```powershell
git switch deviltalk/m1-process-audit
git pull --ff-only origin deviltalk/m1-process-audit
.\run-disk.ps1 -Network -LargeFiles
```

These switches are optional. Add `-AllowRestart` for in-place guest restarts. Without it, QEMU exits on a reset, including when you select Restart. Omitting `-Network` leaves the virtual adapter disconnected. Omitting `-LargeFiles` opens the original V1 shared disk. To prepare the disk files without compiling or booting, add `-PrepareOnly`.

At the shell type `desk`. The dock opens twelve windows. Right-click anywhere for Workspace. Press Esc to focus Terminal. The scheduler uses roughly 3.4 ms turns and gives a waiting input event the next turn without resetting the normal rotation. Ordinary terminal typing redraws the input row. From Workspace use F for Files, P for Settings and W for Web.

| What to try | Expected result |
|---|---|
| Files → New file → type `demo` → Enter | The editor opens an empty shared file. Type text and click Save or press Tab. Use Back to return to the root. Run `cat /demo` in Terminal. |
| Files → New folder | Enter a name to create and enter a directory. Use Up to go to its parent. Each page shows nine entries. Keys 1–9 open an entry, N creates a file and D creates a folder. |
| Edit an existing file | Left, Right and End move the caret. Enter inserts a newline. A modified file must be saved or explicitly discarded. A newer filesystem generation blocks a stale save. The editor supports printable ASCII and line feeds. Use `dump` for binary files. |
| Settings | Use keys 1 through 5 for low-detail mode, pointer speed, pointer color, light theme and wallpaper selection. Press G, enter six RGB hex digits and press Enter to generate a custom gradient wallpaper. Space cancels. Changes last for this boot. Try the plain background first on slower laptops. |
| System → Processes | See live IDs, applications and capability masks. Click Next or First to page. Use `kill ID` in Terminal only for a process you intend to stop. |
| Web | Sign in as operator, enable `wan on` and use the HTTP test below. The reader displays bounded text and runs no scripts. |

## Digital forensics

The guest supports DevilTalk 1 MiB shared images. The Python companion also supports [offline partition recovery](#offline-partition-recovery). Each shared commit replaces one of two generations. **Stop writing to the shared disk after a deletion.** The tools look for an absent path and a vacated inode in consecutive generations. A removal can also result from quarantine. Respect the operator's quarantine policy. Never open recovered data as a program.

### Guest

On disposable disks, log in as operator and select `shared` at the shared root. Use a fresh name for this example.

```text
put gone recovered
rm gone
case recover /gone found
home
cat found
```

Recovery verifies the previous metadata and selected SHA-256, creates a new home file and records a RECOVER audit event. Existing names are refused. The source stays unchanged. Use offline recovery above the 8192-byte home limit. The guest's `case time` and SOC Timeline provide separate boot-relative audit context. They cannot establish wall-clock file timestamps.

### Offline case on Windows

Close QEMU. Work with a protected copy of the correct disk. Substitute the V2 filename if your launcher uses it. Python 3.10+ uses only the standard library. The following example assumes the retained generations still show removal of /gone.

```powershell
$disk = ".\\deviltalk-files.img"
$case = ".\\dfir-cases\\lab01"
New-Item -ItemType Directory -Force .\\dfir-cases | Out-Null
python .\\dfir.py inspect $disk
python .\\dfir.py acquire $case operator $disk
python .\\dfir.py recover $case operator /gone
python .\\dfir.py transfer $case operator analyst
python .\\dfir.py report $case analyst
python .\\dfir.py verify $case
```

Inspect opens the image read-only. It checks labels, committed headers, table structure, extents and payload hashes. A damaged committed bank stops analysis. The JSON lists paths, inodes, byte offsets, lengths, hashes, signature hints and available PNG, GIF or PCAP fields. The timeline compares generations by inode. File signatures are hints and the filesystem supplies no creation or deletion dates.

Acquisition requires a new case directory and saves image.bin. Keep the case private, outside version control and separate from the original. Use one writer. Recovery writes a numbered .bin exhibit, including V2 files up to 32768 bytes. The numbered text report includes metadata, changes and the custody trail through the preceding event. Each numbered JSON event binds the source digest, actor, UTC host time and previous event hash. Save **each printed tip separately**. Verify against the latest trusted tip with `python .\\dfir.py verify $case --tip HASH`. Compare the tip before adding new records. Without an independent tip, a rewritten or truncated history may look valid. Names are self-declared. Transfer changes the recorded custodian only. These files are unencrypted and require host access controls. Interrupted writes can leave incomplete cases. Preserve those files separately and reacquire from the protected image in a fresh directory.

## Standalone recovery

Use an authorized offline copy of a single raw FAT32, NTFS or ext4 partition beginning at byte zero. Choose a 512-byte-sector image from 32 MiB to 128 GiB. The launcher starts QEMU without networking or COM2 and attaches disposable notes, a snapshot overlay over the source and a fresh output disk. The normal guest volumes remain detached. The guest IDE driver rejects writes to the source.

```powershell
.\\run-native.ps1 -Source .\\partition.img
```

1. Log in as operator and enter `dfir`. Look for **NATIVE DFIR**.
2. **Scan** lists deleted entries. **Carve PNG** searches allocation-unit boundaries for contiguous PNGs in free space, checking the signature, chunk lengths, CRCs and end marker. Switching scans resets pending selections.
3. Browse with **Previous** and **Next**. **Toggle** adds or removes the current result. **Queue all** selects every result in scan order. **Clear** clears pending selections.
4. Click **Recover** twice within five seconds. With an empty queue only the current result is copied. Each file receives a separate receipt after SHA-256 readback. **Stop** cancels active work. Completed receipts survive stops and errors. If a file fails, remove it from the queue before retrying. **Verify** checks the saved copy of the selected entry.
5. Wait for **Output verified** and close QEMU. PowerShell exports `exhibit.bin`, `exhibit-002.bin` and subsequent files under the new `dfir-cases/native-...` folder. Keep output.img and the session log. The exporter uses numbered names regardless of names found in evidence. It refuses to overwrite existing outputs. To repeat export, use a fresh directory.

```powershell
.\\export-native.ps1 -Disk .\\output.img -Output .\\fresh\\exhibit.bin
```

| Native reader | Scope |
|---|---|
| FAT32 | Recursive traversal of reachable live directories, 2048 directory sectors, short names and contiguous deleted files. The initial name character is lost. |
| NTFS | Up to 32768 1 KiB MFT records. Free records with an unnamed resident stream or up to 32 uncompressed, non-sparse runs. Split attribute lists are unsupported. |
| ext4 | 1, 2 or 4 KiB blocks, up to 1024 groups and 32768 free inode checks. Deleted files with nonzero deletion time and up to four surviving inline extents. No journal replay. |
| PNG | Contiguous aligned PNGs up to 4 MiB and 4096 chunks. CRC checks do not validate decoded pixels. |

The scan is bounded to 256 results. Individual files fit a 32-bit byte count. Output capacity is the smaller of the image size or 4 GiB, plus two sectors. Each file consumes one receipt sector and whole data sectors. Reused blocks, session expiry and insufficient space can interrupt a batch. Uncommitted bytes can remain on the output disk. Store all outputs privately. A matching hash verifies the copy. It cannot prove the original contents or the order of lost fragments. Use the [host-assisted workbench](#graphical-dfir) for whole disks, credentialed encrypted volumes, mapped FAT fragments and deeper ext4 extent trees.

## Graphical DFIR

Log in as operator, type `dfir` or open SOC tab 8. Select **Guest scan** to find the file removed in the latest shared commit. Click **Recover** twice within five seconds. A new verified copy appears in operator home. Verify and Case report compare that copy with the previous generation. The guest home file limit remains 8192 bytes. Use Evidence for live shared metadata, SHA-256, hex, PCAP and copying. Use Timeline for audit events and E for a SOC report.

### External evidence

Close other writers. Use a dedicated offline image outside the guest's working disks, serial log and output directory. Select only an authorized source. The following examples are alternative launches.

```powershell
.\\run-disk.ps1 -Dfir .\\partition.img -DfirRaw
.\\run-disk.ps1 -Dfir .\\whole-disk.img
```

**Host scan** inventories the one source selected at launch. DTFS images are detected automatically. Use Previous and Next, then Recover twice. Image disk twice creates a full verified copy. Verify rechecks the source, outputs and ledger. Case report writes a JSON inventory and history. Transfer twice changes custody to the other signed-in role. Sign in as that role and use Host scan to reopen the existing inventory. Analysts may review, verify, report and transfer back. Only operators can recover or image. Host actions continue if a guest session expires. Check the output folder before repeating a request.

The native Rust desktop talks to a Python 3.10+ host worker over a dedicated QEMU COM2 stream. Guest requests carry a role and a fixed action, never a host path or credential. Use a trusted guest. Guest roles are advisory on the host. The launcher prints a new private folder under dfir-cases and the updated custody tip after each action. Retain those tips separately. Workbench custody lives for the QEMU session. Its numbered JSON events, inventory and outputs remain on disk after exit. After exit, use `python dfir_bridge.py PATH_TO_CASE --verify-tip FULL_SAVED_TIP` to check the ledger and its outputs against the last independent tip. This offline check does not reread the original source. Host outputs are unencrypted. They are separate from dfir.py case directories. Host scans can take a long time. Large drive candidates are hashed and recovered in chunks with a verified staging file and no overwrite. Use a destination filesystem supporting hard links.

On Linux, use `python3 dfir_bridge.py SOURCE [options] --launch QEMU_ARGUMENTS` in place of the QEMU executable. Supply the usual QEMU arguments including COM1 logging, leaving COM2 and standard I/O free. Select a single volume with `--raw` or `--partition N` and use `--unlock luks` or `--unlock bitlk` as appropriate. Respond to credential prompts on the host. Read-only physical devices, sector sizes and encrypted volumes follow the [drive rules](#whole-drive-analysis). The desktop does not contain native host filesystem or decryption drivers. For known FAT32 fragments, supply `--fat-id`, `--fat-runs` and `--file-hash` when launching the bridge. In PowerShell add `-DfirFatId fat-540672 -DfirRuns '3:1,6:1' -DfirHash $originalSHA256` to a launch with `-DfirRaw` or `-DfirPartition 2`. Replace these examples with the actual directory-entry ID, ordered cluster map and independently known original digest. Host scan verifies the reconstruction before offering it. The map is included in the inventory.

## Whole-drive analysis

Phase 5.6 adds a separate Python 3.10+ host command. Work only on authorized, offline sources. Use a write blocker and a separate protected destination. The reader never mounts a filesystem. A live or failing drive needs specialist acquisition. This command aborts on read errors and can leave an incomplete output. Preserve that partial file separately. Never redirect shell output onto evidence.

### Images on Windows and Linux

```powershell
python .\\drive.py disk.img --layout
python .\\drive.py disk.img
python .\\drive.py disk.img --partition 2
python .\\drive.py disk.img --partition 2 --recover mft-64 --output exhibit.bin
```

Substitute a listed partition number and candidate ID. Use `--sector 4096` for a 4Kn image (default 512). Use `--raw` for a single volume without a partition table. GPT requires matching primary and backup arrays and valid CRCs. MBR supports extended partitions. Layout mode lists partitions without searching for deleted files. A full run hashes all bytes, including gaps, then scans supported partitions. Check every partition status for locked or unsupported volumes. Use `--expected HEX` with a separately saved whole-source SHA-256 on subsequent runs. Recovery rechecks the disk digest before creating a new file. Candidate offsets are relative to the filesystem, including inside unlocked volumes.

Drive analysis reads bounded pages and does not impose the earlier 256 MiB image limit. It streams files without the old 32 MiB ceiling. It lists up to 4096 candidates per partition. Filesystem feature restrictions still apply. JSON output includes hashes and candidate details. Store it securely. This command does not append to the Phase 5.4 custody ledger. For compatible small raw partitions you can still use `dfir.py` to manage a case.

### Linux block devices and encrypted volumes

Use a trusted Linux environment with util-linux and cryptsetup. Run with appropriate device permissions. Choose a source already marked read-only by Linux. Check the device, size and destination first. The examples use placeholders. The tool rejects writable block devices and never changes the input's write setting.

```bash
lsblk -o NAME,SIZE,RO,TYPE,MOUNTPOINTS
python3 drive.py /dev/DEVICE --layout --image /evidence/new.img
python3 drive.py /evidence/new.img --partition 2 --unlock luks
python3 drive.py /evidence/new.img --partition 2 --unlock luks --recover inode-12 --output /evidence/item.bin
python3 drive.py bitlocker.img --raw --unlock bitlk
```

Acquisition copies the entire source and checks the output digest. Unlock is opt-in and requires an authorized credential. The tool attaches only the specified range to a read-only loop device, asks cryptsetup for a read-only mapping, checks it, scans and closes both devices on normal completion or handled errors. Enter the passphrase or supported recovery password at the terminal prompt. For LUKS, an owner-only key file can be supplied via `--key-file PATH`. Keep credentials out of reports. Protect extracted plaintext. After a forced interruption, check for leftover mappings and loop devices. Linux CI covers a LUKS2 fixture. BitLocker handling has a simulated command and cleanup test only. Other layers such as LVM or RAID require separate preparation.

### Fragmented files

- NTFS follows retained data runs in logical order, including backward physical jumps. It checks the volume bitmap and rejects overlapping or reused clusters. Split attribute lists remain unsupported.
- ext4 follows retained extent indexes up to five levels with bounded traversal. It requires free metadata and payload blocks, no holes and a complete mapping. Cleared mappings cannot be reconstructed this way.
- FAT32 can lose the cluster order after deletion. With an independently recorded run map and original SHA-256, add `--fat-runs 3:1,6:1 --file-hash HEX` to a FAT32 recovery command. Each pair is a starting cluster and count in logical order. A mismatch, duplicate or allocated cluster stops extraction. Without a map the earlier contiguous assumption still applies. The tool does not guess missing fragment order.

Run `python -m unittest discover -v` for platform-independent tests. Linux CI also uses a newly created GPT disk, a read-only loop device and a disposable LUKS2 partition for end-to-end recovery.

## Offline partition recovery

Phase 5.5 adds Python 3.10+ readers for single raw partitions up to 256 MiB. Use an authorized, unmounted, protected image copy starting at filesystem byte zero. Whole partitioned disks, physical devices, encrypted volumes and journal replay are outside this reader's scope. Source images are opened read-only. The tool loads the partition into memory and never mounts it. It limits results to 4096 candidates and 256 MiB total. Use drive.py or the workbench for larger images and files. Use a fresh case directory. Keep copies private.

```powershell
$disk = ".\\partition.img"
$case = ".\\dfir-cases\\lab55"
New-Item -ItemType Directory -Force .\\dfir-cases | Out-Null
python .\\dfir.py inspect $disk
python .\\dfir.py acquire $case operator $disk
python .\\dfir.py inspect "$case\\image.bin"
$id = Read-Host "Paste a candidate ID from recoverable"
python .\\dfir.py recover $case operator $id
python .\\dfir.py report $case operator
$tip = Read-Host "Paste the tip printed by report"
python .\\dfir.py verify $case --tip $tip
```

Save each tip outside the case. See [custody limitations](#digital-forensics). The path field is a candidate ID for these formats. Filenames are untrusted hints. Inspect numbered .bin files as data. A hash confirms reproducibility against the image. It cannot prove that bytes match the original before deletion.

| Reader | Recovery scope |
|---|---|
| FAT32 | Deleted short entries in reachable directories. First name byte is lost. Requires free clusters and assumes contiguous storage. Fragmented files can produce incorrect bytes. |
| NTFS | Free MFT records with resident data or supported uncompressed, non-sparse unnamed runs on free clusters. Requires supported record fixups and single-stream MFT metadata. No split attribute lists or alternate streams. |
| ext4 | Free deleted inodes retaining supported initialized extent trees. Also searches free blocks for aligned contiguous PNGs with intact chunk CRCs. Filenames and deletion times are unavailable. The same bytes can appear under both inode and PNG IDs. |

Overwriting, TRIM, stale metadata, uninitialized groups and unsupported layouts can leave no usable candidates. These readers check selected structures and allocation information. They do not verify every filesystem checksum or repair damaged volumes. No results cannot establish that nothing was deleted.

Run `python -m unittest discover -v` for platform-independent fixtures. The Linux CI script `filesystem_smoke.py` additionally creates disposable 64 MiB images. Only the fresh NTFS fixture is temporarily mounted for creating and deleting the sample. Recovery runs after unmount.

## Security Operations Center

Boot with `.\run-disk.ps1` for persistent evidence copies and reports. Add `-Network` to attach the emulated adapter. Log in using `login` or `login analyst`, then enter `soc`. Opening the dashboard never enables networking. The operator controls `wan on`. From Workspace use **O** or the leftmost dock icon. An orange SOC badge appears in the top bar for unread updates. Press **Esc** for Terminal, `soc status` for a brief summary or `soc export shift.txt` to save a named report.

| Tab | Controls and interpretation |
|---|---|
| 1 Overview | Review sampled audit-chain verification, retained event counts, open and assigned cases. Triage jumps to the incident queue. |
| 2 Traffic | RX and TX bytes per second sampled about every 0.66 seconds while the SOC is visible. The 36-sample graph uses the elapsed guest ticks between repaints. Totals count guest RTL8139 frames received by the driver and submitted for transmission since boot, excluding CRC. This is not a capture of host traffic. |
| 3 Processes | Page through live user threads, program labels and decimal capability masks. Recent launch, exit, kill and reap events use guest ticks. Boot demos and disk programs have generic labels. |
| 4 Evidence | Cycle shared files in inode order. Inspect a SHA-256 snapshot, signature hint, classic PCAP summary when applicable and 70-byte hex pages. Long paths show their suffix. Reselect the file after a shared write. Copy home creates a new file up to 8192 bytes. |
| 5 Incidents | Select a row, assign it to your role, resolve or reopen it. New review creates a manual case. Both roles share the queue and may update it. The second page shows older records. |
| 6 Timeline | Cycle event categories, page through matches or click a row to focus on its thread. |
| 7 Alerts | Inspect changed cases, open one for triage or mark all read for the signed-in role. |
| 8 DFIR | Investigate guest history or host evidence, recover files, verify and report. |

Use `soc find auth 0` or `soc find network all 0 180` to set a timeline filter. Syntax is `soc find GROUP [TID|all] [SKIP] [SINCE]`. Groups are all, alerts, auth, process, network and storage. Counts cover the matching entries in the current boot's 64-event audit ring. SINCE is a guest tick. Flags classify audit events and can differ from incident counts. `soc read` acknowledges updates without resolving cases.

Rules flag three authentication failures, five recorded refusals or three failed network operations in 1080 guest ticks (about a minute). Each threshold is counted separately across the guest. Invalid user buffers, protection kills (codes 13 through 17) and broken audit chain transitions also trigger review. Repeated triggers within the window update an unresolved incident, grouped by thread for buffer and protection events. Hit counts include the triggering burst. Denial logging is sampled. Threshold alerts and the built-in fault demos can produce false positives. No rule blocks traffic or kills processes.

Operators can run `soc policy strict` for thresholds of 2, 3 and 2, or `soc policy standard` to restore defaults. After four 180-tick windows, file commits and network completions are checked independently against their preceding four-window mean. A burst triggers once per window at 8 or more events and over triple the mean (strict mode uses 5 and over double). Idle windows count. Use `soc lockdown on` to stop guest WAN requests and prevent reactivation. `soc lockdown off` permits a separate `wan on`.

The board retains 12 cases, preferring a resolved case among the oldest three for eviction. Boot numbers distinguish guest tick epochs. Selection and traffic charts reset on logout. Check `soc policy` for storage status and use `soc sync` before resetting. Background saves can lose recent changes on abrupt shutdown. The labeled notes disk reserves sectors 8–13 for two alternating checksummed generations of cases, read cursors and policy. A damaged payload can roll back to the previous generation, including its policy. Verify settings after recovery. RAM-only changes disappear on restart.

Close QEMU and back up all disk images together before using quarantine. As operator, use `soc hold /sample` on a shared file, then `soc vault 1` to inspect the returned slot and `soc free 1` to restore. Slots 1–8 occupy sectors 16–535 on the notes disk. Keep it paired with the same shared image and format. A verified copy precedes unlink. Restore requires the original directory and refuses differing content. An identical file after interruption allows recovery to finish. Damaged or unfinished slots may require recovery from backup. Files remain readable in raw images, snapshots and existing copies. There is no encryption, secure erase or protection against a host rewriting checksums.

 **E** or **Export report** writes a new text file to the current role's home root. Reports contain the incident list, the latest role and status, audit verification result, traffic totals, recent process events and the last inspected file's metadata and digest if selected. Reports do not contain the raw exhibit. They reflect the captured file generation even if the shared file subsequently changes.

### Copy a report to Windows

Close QEMU first. From the repository root, list the operator reports, then copy a named report to a new file. Replace `shift.txt` with the actual name and use `analyst` for the other role.

```powershell
python .\export_soc.py operator
python .\export_soc.py operator shift.txt .\investigation.txt
```

The tool validates the selected home image banks, writes only to a new destination and prints the exported SHA-256. Home disks are unencrypted. Host access bypasses guest login and the role argument simply selects a partition. Checksums detect corruption but cannot authenticate a report or prevent deliberate alteration.

## Digital forensics

Boot with `.\run-disk.ps1`. Sign in using `login` or `login analyst`. No network adapter is required. These Terminal commands read absolute paths from the mounted shared volume regardless of your working directory. They never open a private home as an evidence source.

On a disposable disk, use unused names for this exercise.

```text
shared
put exhibit hello
case info /exhibit
case hex /exhibit
case hash /exhibit
case copy /exhibit raw
case verify /exhibit raw
case report /exhibit report
case time 0
home
cat report
cat raw
```

Expect five bytes, hex `68656c6c6f`, and an exact match. Use `cat report 108` to continue a long report. Run `shared` before creating more shared test data.

| Command | What it reads or writes |
|---|---|
| `case info /file` | Signature hint, length, inode slot and shared volume generation. A signature is only a hint. This filesystem has no file timestamps. |
| `case hex /file [offset]` | Up to 28 bytes in hex and printable ASCII. Input offsets are decimal, row addresses hexadecimal. Try offset 28 for the next page. |
| `case hash /file` | SHA-256 over the current bytes. Join the three hex lines. Every file command also checks the mounted digest. |
| `case time [N]` | One retained audit event with sequence, guest ticks since boot and the current ring verification result. Zero is newest. The 64-slot ring can rotate between commands. Use host serial captures for a longer history. |
| `case copy /file NAME` | Creates an exact byte copy up to 8192 bytes in the signed-in home root. |
| `case verify /file NAME` | Compares the shared file with that home copy byte for byte. |
| `case report /file NAME` | Creates a text record of the source path, volume generation, inode, length, signature, collection tick and full SHA-256. Works even when the original exceeds the home size limit. |
| `case pcap /trace` | Parses classic PCAP 2.4 Ethernet files, both byte orders and both timestamp resolutions. Counts captured bytes, frames, IPv4 TCP and UDP protocol fields, other frames and shortened captures. Shortened frames can also count toward a protocol. No live traffic, stream reconstruction, VLAN decoding or PCAPNG parsing. |

Use `shield mark` then `shield save first.snap` to preserve a baseline. After reboot, log in as the same role, run `shield load first.snap` and `shield check`. If a baseline is already active, save it if needed and run `shield reset` before loading. The loader checks the snapshot format, checksum and path structure. The disk is unencrypted and the checksum is unauthenticated. Keep an independent trusted copy when provenance matters.

Home outputs require disk mode and a new single-component name of up to 24 characters. Each command observes its own snapshot. Recheck the source after copying. These tools examine mounted data and provide no physical write blocker or authenticated chain of custody.

## Shield security toolkit

Sign in using `login` or `login analyst`. Both roles can use Shield. Open `desk`, press **A** from Workspace, then select **Shield** in Audit. Click **Mark baseline** once and **Check files** after a change. Use **Events** to switch back. The indicator turns orange when a check is needed or differences exist. A second mark cannot silently replace the baseline.

In Terminal, run this exercise on a disposable disk with an unused name. Start with no active baseline.

```text
shared
shield verify
shield mark
put sample.txt hello
shield check
shield diff 1
shield alerts
shield recent
shield net
```

Expect one addition and the path `/sample.txt`. To inspect an edit, run `shield reset`, then `shield mark`, change the file with `put sample.txt updated` and run `shield check`. Reset discards the current snapshot. It does not delete files.

| Command | Interpretation |
|---|---|
| `shield` or `shield verify` | Recomputes the retained chain and reports the retained count or first failing sequence. The GUI uses the latest periodic verification. |
| `shield mark` | Records the current shared paths, types, sizes and SHA-256 digests in RAM. Choose a known-good starting state. |
| `shield check` | Rehashes mounted shared file bytes, checks stored digests and compares paths, types, sizes and hashes. Includes directories. A rename counts as removal and addition. |
| `shield diff N [page]` | Repeats the scan and prints change N, starting at 1. Added or changed paths appear first in current slot order, then removed paths in baseline order. Each page shows up to 81 path bytes. Numbers can change after edits. |
| `shield alerts` and `shield recent` | Shows counts or four newest flagged records from the last 64 retained events. Includes denied calls and refused actions, failed authentication, kills and invalid pointers. Recent also includes failed network requests. Boot demos and manual kills can generate these events. Repeated syscall denials are sampled. |
| `shield net` | Reports virtual adapter state, sent and received packet counters since boot and network failures in the retained audit ring. Sends no traffic and records no packet payloads. |
| `shield save NAME` / `shield load NAME` | Save or restore a checksummed baseline in the signed-in role's home. |
| `shield reset` | Clears only the active session snapshot. Logout, session expiry and reboot also discard the RAM copy. |

Checks cover the mounted shared tree only, even if the shell is in a home directory. They exclude private homes, ROM files and the separate Notes volume. The tool compares snapshots and cannot report transient edits that were undone. It does not reread raw sectors or establish that the starting files were trustworthy. A compromised kernel can alter both snapshots and logs. Keep separate host captures for investigations. No networking switch is required.

## Desktop latency checks

Run `python graphics_smoke.py` after a disk build. The first six key samples use the original test sequence. The 30-key summary reports the median, 95th percentile and maximum from QMP submission to an observed change in the Terminal input row. These times include screenshot capture and host scheduling. Compare repeated runs on the same machine. The test also moves the pointer across typed text and checks for leftover pixels.

For a manual check, type in Terminal while moving the pointer, drag a window, and play a short clip while typing. In graphics mode each synthetic boot demo gets one turn per eight rotations. Kernel tasks and launched programs keep their regular turns. This slows the demo counters. Text mode retains the original schedule. The clock and terminal rows can update independently. Overlapping live windows, panels and changes in window order can still trigger full repaints.

## Desktop controls

- **Start** opens all ten applications. The dock marks open apps. **Running** switches to any open window, including minimized windows.
- **Alerts** lists recent audit records. Select the panel to open Audit. Select the clock for the current month. Time follows the QEMU hardware clock, typically UTC.
- **System** samples busy time every 288 timer interrupts by counting ticks outside the two kernel idle loops. It estimates guest activity, including the demo workloads. RAM figures use usable boot memory minus free frames. The heap is included in RAM usage.
- **Power** requires an operator session. Save changes in Notes and Files before using it. Click the same action twice within five seconds. Unsaved terminal work and session-only browser data will be lost. This only controls the QEMU guest.
- Use `python -m unittest -v test_desktop test_web_bridge` for the Rust UI and Python bridge tests. The Rust tests need host rustc. The graphical and network CI jobs use temporary QEMU disks.

## Storage choices and account boundaries

The launcher creates dedicated QEMU images. Close QEMU before copying or backing them up. Never attach a physical disk. Use only one instance at a time.

| Disk | Access and limits |
|---|---|
| `deviltalk-notes.img` | Six original shared note slots. Both the desktop and the notes app use these. |
| `deviltalk-files.img` | Default shared directory tree with 63 entries, up to 8 KiB per file. |
| `deviltalk-files-v2.img` | Optional shared directory tree with 63 entries, up to 32 KiB per file. |
| `deviltalk-homes.img` | Two independent 1 MiB partitions, one for each signed-in role. Each uses V1 limits. |

The first `-LargeFiles` launch copies the newest committed tree from a clean V1 image when one exists. The importer checks both committed snapshots, validates paths and hashes and publishes a new file via a hard link. It refuses an invalid source or an existing destination. If no V1 image exists the launcher creates a blank V2 volume. Use a local filesystem that supports hard links such as NTFS. **V1 and V2 diverge after the copy.** Use the same switch on later boots to see your new work. Never remove the original to fix a migration error.

Type `fs` to check the current volume and its limit. Type `login`, enter your passphrase, then type `home` to enter your role's volume. Try `put test private`, `shared`, `cat test`, `home`, `cat test` and `logout`. Use an unused test filename. Guests cannot select a home. The home selector stays on a failed home instead of redirecting writes into shared storage. On expiry, the next private command is cancelled.

The Files window and `run view` always use shared storage. The notes application always uses shared slots. In a home, bare file names such as `note1` are ordinary home paths. The host can read raw images. Homes are separated by console policy and are unencrypted. Anyone with host access or a rebuilt credential configuration could read them. Keep secrets out of test images.

## Shell and application checks

- Press Up and Down to recall recent commands and restore a draft. Tab completes command prefixes. `history` shows the four most recent entries. The 12-entry memory only stores recognized commands without arguments and clears on account transitions.
- Try `cat /demo | upper`, `cat /demo | lower` and `cat /demo | count`. The first two transform a preview. Count reports the full byte length. These are bounded built-in filters. Arbitrary process pipelines and scripts remain future work.
- Type `run view`, enter an absolute path such as `/demo` and press Enter again to advance 64 bytes. Type `quit` to exit. A change to the shared volume invalidates the read handle. Only programs with SHARED_READ can obtain one. System calls 13, 14 and 15 open, read and close it.
- Type `run recv`, then `run send` and enter a message within about 12 seconds. The eight-message queue resets on login and logout. A receiver sleeps without holding the queue lock. A process from a prior session cannot use the new channel.

## Shared filesystem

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
- The shared tree is visible across sessions. `lsrom` lists built-in files. Use explicit paths like `./note1` or `./readme.txt` for names that otherwise invoke the legacy shell commands.
- Disk mode uses the secondary IDE master. Sector 0 holds the label, 1–2 hold the generation headers, 3–18 hold two inode tables and 19–2034 hold two extents per inode on V1. V2 finds a contiguous free run in sectors 19–2047 without overwriting the current generation. It needs scratch space for the full replacement. Fragmentation can prevent a write even if the total free space looks sufficient. The guest flushes and verifies new data and metadata before publishing the header. Boot selects the newest intact generation. The checksums detect corruption but cannot authenticate a disk. Deleting files does not securely erase their contents.

For a disposable session, run `.\build-user.ps1` followed by `cargo run`. In this mode notes and files disappear on reboot. QEMU replaces serial.log at startup, so save useful captures before rebooting.

## Native HTTPS and downloads

Windows now needs LLVM Clang. If missing, run `winget install --id LLVM.LLVM -e` and reopen PowerShell. The build checks PATH and the standard LLVM folder. Set CLANG to an alternate executable if needed. The first build obtains [BearSSL 0.6](https://www.bearssl.org/) and verifies a pinned SHA-256. For offline builds place the official archive in target/bearssl-0.6.tar.gz or set BEARSSL_ARCHIVE to its location. Include its MIT license with redistributed binaries.

Run `.\run-disk.ps1 -Network -LargeFiles` without -SkipBuild after pulling this upgrade. In Terminal run `login`, enter the operator passphrase and run `wan on`. Try `https example.com /`, `reply` and `wan stats`. Open `desk` then Web. Enter `https://example.com/` and press Go. No web bridge is required for direct requests. A bare hostname or http:// selects plain HTTP. DNS uses plaintext IPv4 queries. host.qemu and gateway.qemu are host aliases for 10.0.2.2.

- **Native TLS 1.2** appears when a verified connection delivers a parsed HTTP response. BearSSL uses ECDHE, AES-GCM or ChaCha20-Poly1305, a named server, guest RTC and RDRAND. HTTPS requires DNS names and never retries over HTTP. The launcher exports the host Python SSL context’s server-auth CA list via QEMU firmware. Up to 256 CA certificates are accepted, with RSA or EC keys understood by BearSSL. Trust the host and check the clock. This educational client lacks revocation checking, full browser certificate policy and TLS 1.3. Avoid credentials and sensitive transactions.
- **Find** searches rendered text. Type up to 24 characters and press Enter to cycle through matches. Press Find again to exit. Use arrows or the bottom buttons to page. Mint links support simple quoted HTTP(S) destinations, root paths and relative paths. Direct HTTPS pages cannot link to HTTP. Stop or edit the address to cancel a pending preview.
- **Download** queues a fresh GET of the current address. **Files** toggles the transfer panel. Five entries share one worker. Cancel stops a queued or running transfer. Retry goes to the back of the queue. Clear removes the history row only. Progress measures HTTP bytes received until the file is committed. The new request may return different content than the preview.
- Only complete status 200 responses can be saved. Open the shared Downloads folder in Files. Printable text uses names like web-0001.txt and other data uses .bin. Remote filenames are ignored. Existing files are never replaced. Downloads are visible to other guest users. The limit is 8 KiB on legacy volumes and 32 KiB with -LargeFiles. No automatic installation, execution, resume or decompression.
- `wan stats` reports completed requests, errors, elapsed time and active state. WAN shutdown or logout clears the queue and history. Saved files remain.
- CI generates a temporary CA and server certificate outside the kernel. QEMU checks a trusted handshake and wrong-host rejection, then tests a browser link and byte-for-byte download from a chunked response.

## Search and HTTPS text previews

Start the optional helper in a separate Windows PowerShell from the repository root.
It uses Python 3.9+ and the standard library. Keep it running during browsing.

```powershell
python .\web_bridge.py
```

Boot with `.\run-disk.ps1 -Network -LargeFiles`, then enter `login`, your operator
passphrase, `wan on` and `desk`. Open Web. Use Clear between tests.

| Input | Action | Expected preview |
|---|---|---|
| `https://example.com` | Go | Native TLS when supported |
| `operating system` | Wiki | Wikipedia titles and snippets |
| `rust language` | Search | DuckDuckGo HTML results when available |
| `!rust language` | Enter | Keyboard shortcut for web search |
| `?operating system` | Enter | Wikipedia search using the keyboard |
| `wiki Operating system` | Go | Wikipedia article text |
| `https://localhost` | Go | Loopback or DNS rejected |
| `example.com` | Go | Direct unencrypted HTTP without the helper |

Click a mint title to follow a link. Each of three tabs retains a page and up to 12 navigation entries. The x resets its slot. Back and Forward request the selected page again. Reload repeats the current request. Star toggles one of 12 shared bookmarks. Saved and History list clickable entries. These controls are session-only. Logout and WAN shutdown clear browser data.

Both direct and helper pages can show links. Search terms prefixed by ! go to DuckDuckGo. The provider can throttle or block automated searches. Web results can list sites outside your allowlist. Review a hostname before adding it with --allow. The helper stores up to 128 long URLs as short references until it closes or evicts them. A bookmark with an expired reference requires a new search.

Editing clears the previous response. Try editing a query while it loads and check
that stale text stays hidden. Wait for the outstanding request before submitting again.
Search accepts up to 63 ASCII characters. Direct URLs accept 192 ASCII characters. Use the exact title
for article previews. Results are text only. Redirects and scripts are disabled.

For helper requests only, Windows verifies the remote HTTPS certificate. The guest connects over **unencrypted
HTTP** to the QEMU host alias 10.0.2.2 on port 8765. The helper listens on loopback
and other local programs can reach it. Use only public queries and pages. Never enter
passwords, tokens or private data. Wiki terms go to English Wikipedia. The status
line reports the helper response for bridged requests. The default hosts are
en.wikipedia.org, example.com, example.org, www.rust-lang.org and doc.rust-lang.org.
To trust another public hostname, restart with `python .\web_bridge.py --allow www.python.org`.
Stop with Ctrl+C. TLS for helper requests terminates on the host. Short direct result URLs use native navigation and are outside the helper allowlist.

Run `python -m unittest -v test_web_bridge` for offline helper tests. Test the
address parser with `rustc --edition 2021 --test src/reader.rs -o reader-tests.exe`
and `.\reader-tests.exe` in PowerShell.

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

Look for HTTP status 200, the text and increasing packet counters. The default guest configuration uses fixed IPv4 10.0.2.15/24, gateway and host alias 10.0.2.2, and DNS proxy 10.0.2.3. Use `resolve HOST` for a DNS A lookup, `get HOST [PORT] [/path]` for an HTTP/1.0 preview and `udp HOST PORT MESSAGE` for one request and reply. Requests run on the executor with an approximately twenty-second deadline. Only one can run at a time. Type `reply` to inspect a pending request or the last terminal result after another command. Use `dhcp` for dynamic addressing. A successful DHCP command switches subsequent requests to acquiring a fresh lease. `wan on` selects static configuration again. `wan off` cancels pending traffic.

Before stopping the test server, enable `wan on`, open `desk`, select Web and enter `10.0.2.2 8080 /test.txt`. Press Enter or Go. Use separate spaces for the host, numeric port and path. The wire buffer holds 40 KiB including up to 8 KiB of headers. The terminal previews 81 body bytes. Web offers eight pages of 64 × 16 characters, omits markup and suppresses simple script and style blocks. Direct guest requests have no automatic redirects, cookie store, form submission, active content or general application socket API. Stop the test server with Ctrl+C when done. The separate `net local` test stays inside the kernel.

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

The guest, analyst and operator share one console and six note slots. Mailboxes are session scoped. Never put secrets there. Clearing a note does not securely erase the old disk copy. The built-in `notes.txt` demo is separate from `note1` through `note6`.

## Graphical desktop

Launch with `.\run-disk.ps1` or the regular `cargo run` command. Both use QEMU Standard VGA. For a manual QEMU invocation, use `-machine pc -vga std -smp 1` with the default PS/2 devices. If QEMU captures the mouse, use its input-release shortcut shown in the window title. Do not add a USB tablet to this configuration.

1. At the shell, type `desk`. Look for the workspace menu, top status bar, white pointer and nine dock icons. A machine without a supported framebuffer falls back to the text launcher. If mouse initialization fails, the top bar reports keyboard mode.
2. Left-click **Calculator**, then try `6 * 7 =` with the buttons. C clears the display. The calculator handles a single signed integer operation at a time. Try dividing by zero.
3. Drag the title bar, pull the bottom-right grip, then try the minimize, maximize/restore and close controls from left to right. Click a dock icon to raise or restore a window. Click the active icon to minimize it. A right-click anywhere brings Workspace forward.
4. Open **Notes**, select a test slot, type up to 63 printable ASCII characters and press Enter or click Save. Revert reloads the stored version. A dirty note must be saved or reverted before closing or switching slots. Check storage mode in the window. Only disk mode persists between boots.
5. Open **System** for live counters or **Audit** for the same recent-event summary available on the console. Press Esc to bring Terminal forward. Run `cat note1` to check slot 1. A second Esc inside Terminal retains the normal shell behavior of cancelling program input. A masked passphrase prompt takes priority over desktop controls.

From Workspace, System or Audit, use H for Home, T for Terminal, C for Calculator, N for Notes, S for System and A for Audit. In Terminal type `desk` again to return to the menu. Graphics remains active until reboot. Closing the Terminal window hides the shared shell without killing its foreground process.

### Graphics regression test

After the disk-mode build, close the VM and run `python graphics_smoke.py` from the project root. It boots a temporary copy with disposable disks, sends QMP relative movement and button events, reads QEMU screen captures, checks window geometry and checks the saved note directly on the temporary disk. PNGs are written to `target/desktop-tests/`. The regular `python smoke.py` test continues to exercise the original text launcher and ISO boot.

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
# Alternative for a live terminal session. Ctrl+C stops it.
python monitor.py serial.log --follow
```

The disk launcher archives a nonempty previous serial.log in the ignored audit-captures folder. Keep only the logs you need. The live reader checks appended records, waits for complete lines, and stops on a broken link or detected rotation. It does not re-read earlier bytes. Use the exact binaries that produced the log. The image checker needs at least one shell-launched application. The host monitor requires Tk for its optional GUI. It shows the newest 500 events. Without a baseline, flags are rule-based. To train its transition model, save a separate trusted capture before a new boot.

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

## Media and sound

From the repository in Windows PowerShell after the initial setup, use the same disk and network flags you normally use. For example, with a local clip and a QEMU build with DirectSound support, run

```powershell
.\run-disk.ps1 -Audio -Media ".\clip.avi" -Network -LargeFiles
```

Omit `-Media` to start empty. QEMU reads the selected file at startup via fw_cfg. The guest retains a read-only copy up to 4 MiB until shutdown. Anyone using this VM can see the attachment. The regular shared Files limits still apply to files on disk. Media also works without `-Audio` for images and silent video. With audio enabled, QEMU exposes an AC'97 output device and the PC speaker. **Beep** tests the speaker separately from media volume. Start with low host volume.

1. Enter `desk`, then press **M** from Workspace or click the pink play tile. Open a file in shared Files, or choose **Attached** to return to the startup file.
2. Use Space for play/pause, S for stop, L for loop, M for mute. Click the timeline to seek. In Fit mode the left/right arrows seek by one second and up/down change gain. Use + and - for fixed zoom levels, arrows to pan and 0 for Fit.
3. Click the top volume indicator to mute playback. Hover over the dock for labels. The leftmost monitor hides or restores visible windows. Minimized playback continues. Close Media to stop it.

The guest reads uncompressed Windows BMP (1/4/8/24/32 bits, up to 4096 per side), mono or stereo PCM WAV (8 or 16 bit at 8–48 kHz), and AVI with raw BGR24 video first and optional PCM second. AVI uses a flat movi list, up to 600 frames and 1024 audio chunks. Compressed formats including MP4/H.264, MP3, PNG and JPEG require conversion. For a small test from your own video, use FFmpeg on the host and choose a new output filename.

```powershell
ffmpeg -n -i input.mp4 -map 0:v:0 -map "0:a:0?" -t 6 -vf "scale=160:90,fps=10" -c:v rawvideo -pix_fmt bgr24 -c:a pcm_s16le -ar 16000 -ac 1 clip.avi
```

Run `python -m unittest discover` with host Rust installed for parser and window tests. After the disk build, `python graphics_smoke.py` includes `python media_smoke.py`. The latter uses disposable disks, VGA pixel checks and QEMU WAV capture of a synthetic 500 Hz test signal. It checks the guest AC'97 path independently of host speakers. Check DirectSound and the separate Beep control by ear on Windows.
