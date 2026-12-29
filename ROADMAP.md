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

## In progress

- [x] Ring-3 Rust review tool for recent denied calls, kills, authentication failures and bad pointers

## Next

- [x] Require operator login for tamper, repair, forge and halt demos

## Known limits
- The memory of a finished program is reclaimed by the reaper. The kernel heap never shrinks (kernel stacks are pooled), and the thread table keeps one small entry per thread ever started
- Ring-0 code can rewrite the log and its hash chain in RAM. verify-audit.ps1 catches that only for history the host already received; an attacker can also stop sending, and the serial stream is unsigned
- The log is a 64-entry RAM ring and is lost on reboot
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
- [ ] M1e: process lifecycle: exit, free memory, run from the shell, ps, kill (implemented, pending QEMU verification)
- [ ] M1f: manifest capabilities; the audit log records the SHA-256 of each program started (implemented, pending QEMU verification)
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
| Storage | Two labeled QEMU IDE disks, verified writes, alternating metadata and file extents, recovery | General block device queue and dynamic allocation |
| Files | Shared hierarchical shell filesystem, 63 entries, 8 KiB binary files, six separate note slots | Ring-3 file handles and per-user access rules |
| Shell | Program launcher, paginated process list, scrolling program output, session and diagnostic commands | History, completion and pipes |
| IPC | Eight-entry FIFO with separate send and receive capabilities and kernel-supplied sender ID | Private channels, blocking receives and access control per channel |
| Network | Local echo and opt-in RTL8139 with QEMU NAT, IPv4 default route, DNS A queries, UDP and HTTP/TCP | DHCP, TLS, application sockets and asynchronous polling |
| Identities | Guest, operator and optional analyst credential, audited login and logout | General user database, process identity and separate home directories |
| Desktop | QEMU Standard VGA framebuffer, PS/2 pointer, stacking compositor, dock, six built-in windows, keyboard fallback | Isolated GUI clients, alternate resolutions, USB HID and accessibility |
| Monitoring | Offline rules and optional host-trained transition model, terminal and Tk views | Validation against labeled captures and long-running streaming analysis |
| Distribution | Local BIOS ISO builder and a disposable QEMU smoke test | Release signing, UEFI and physical hardware support |

See [TESTING.md](TESTING.md) for the Windows runbook. A checked implementation item is not a production security guarantee.
