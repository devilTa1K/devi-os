# DevilTalk roadmap

A small, security-first hobby OS in Rust (x86_64, runs in QEMU).
A learning and portfolio project, not production-grade.

## Done
- [x] Stage 0-1: toolchain, bare-metal kernel, VGA text output
- [x] Stage 2: IDT, CPU exceptions, double-fault handler on its own stack
- [x] Stage 3: PIC, timer, keyboard
- [x] Stage 4: paging, frame allocator, kernel heap
- [x] Stage 5: async tasks, preemptive round-robin threads
- [x] Stage 6: ring 3 user mode, capability-checked syscalls, fault handlers that kill hostile apps
- [x] Stage 7: SHA-256 hash-chained audit log
- [x] Stage 8: capability-gated RAM files, shell with audited grants
- [x] Stage 9a: NX, W^X user pages, non-executable heap
- [x] Stage 9b: SMEP and SMAP
- [x] Stage 9c: guard pages under kernel stacks
- [x] Stage 9d: syscall filtering, with one-way narrowing
- [x] Stage 9e: shell passphrase for grants (masked input, lockout, audited failures); manually functionally tested
- [x] Stage 10a: serial audit export, host-side verifier (verify-audit.ps1), forge demo for the external anchor
- [x] Stage 10b: host-side rule-based explainer (explain-audit.ps1); reads of the secret file are logged
- [x] Stage 10c: AUDIT_READ capability and a log-read syscall with validated user pointers (ring-3 apps J, K, L)

- [x] Ring-3 Rust review tool for recent denied calls, kills, authentication failures and bad pointers

- [x] Require operator login for tamper, repair, forge and halt demos

## Known limits
- The memory of a finished program is reclaimed by the reaper. The kernel heap never shrinks (kernel stacks are pooled), and the thread table keeps one small entry per thread ever started
- Ring-0 code can rewrite the log and its hash chain in RAM. verify-audit.ps1 catches that only for history the host already received; an attacker can also stop sending, and the serial stream is unsigned
- The guest log is a 64-entry RAM ring. The Windows disk launcher archives the previous serial capture
- The shell runs in ring 0. grant needs a passphrase and diagnostics require operator login
- SMEP is enabled but has no dedicated test
- The passphrase hash is built into the kernel image and uses 20,000 SHA-256 rounds, so only a long random passphrase is safe

## Build note
- Run .\setup-auth.ps1 once to create src\auth_config.rs (gitignored) before cargo run.

## Run your own text-mode programs (M1)
- [x] M1a: per-process address spaces (own page tables, shared kernel half, W^X from the first mapping)
- [x] M1b: separately built Rust user programs (flat binary, own crate); run from the shell; SYS_WRITE with validated user pointers
- [x] M1c: ELF loader (strict validator, segment loader with W^X, per-thread range registry for syscall pointers); rotest and nxtest prove the permissions are enforced
- [x] M1d: program syscalls (write, exit, read_line) with a kernel-owned keyboard focus; Esc and passphrase mode take priority; every hand-over is audited
- [x] M1e covers process launch, exit, memory reclamation, listing and termination. QEMU checks ps, kill and the REAP event.
- [x] M1f records each launched program’s SHA-256 and capability mask. CI compares the viewer’s launch record with its Windows-built ELF and expected permissions.
- [x] M1g: a small user library and sample programs (echo, calc, notes)

- Build note: run .\build-user.ps1 before cargo run (it creates the program binaries the kernel embeds).

## M1e: give memory back
- [x] M1e-1: frame free list with scrubbing, refusal of bad and double frees, boot self-test, mem command
- [x] M1e-2: address-space teardown (skips the shared frame, refuses the kernel and active tables); the loader frees what it took when a load fails
- [x] M1e-3: reaper thread, kernel-stack pool, admission control instead of the run cap, thread table of 250, console kill, REAP audit event; leak test returns frames and heap exactly
- [x] M1e-4: automatic leaktest with a pass or fail verdict, loader failure path tested at every boot, reap completion flag; m1e-verified

## Development branch milestones

| Area | Implemented scope | Remaining work |
|---|---|---|
| Storage | V1 fixed extents, optional V2 dynamic copy-on-write extents, checked migration, recovery and two home partitions | General block queue, fragmentation management and larger volumes |
| Files | 63 entries per tree, up to 32 KiB per V2 file, shared read handles in ring 3, graphical editor | Writable user handles, ownership metadata and discretionary access controls |
| Shell | Recall, Tab completion, three built-in file filters and foreground control | Process pipelines, scripting and path completion |
| IPC | Eight-message session queue, directional grants, sender IDs, bounded blocking receive | Multiple named channels and per-channel policies |
| Network | Opt-in RTL8139, asynchronous IPv4 requests, DNS, DHCP per request, UDP, HTTP and graphical text preview | Native TLS, certificate validation, long-lived lease renewal and application sockets |
| Identities | Guest, operator and optional analyst, distinct home volumes, login-bound messaging | Account database, registration, stronger credential storage and general process identity |
| Desktop | Nine windows, file editing, process list, pointer controls, low-detail mode, prioritized input | Isolated GUI clients, notifications, display modes, USB HID and accessibility |
| Monitoring | Archived host serial captures, incremental chain checking, optional host-trained transition model | Authenticated remote storage and validation against labeled incident captures |
| Distribution | Local BIOS ISO builder and QEMU smoke tests | Release signing, UEFI, installer and physical hardware support |

See [TESTING.md](TESTING.md) for the Windows runbook. A checked implementation item is not a production security guarantee.
