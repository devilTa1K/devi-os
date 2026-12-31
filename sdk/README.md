# DevilTalk window SDK v2

Use a freestanding x86-64 GCC, GNU ld and Python 3 on Linux or WSL. Run from the repository root. This example builds a separate copy of the editor with its own document.

```sh
sh sdk/build.sh my-editor 1 store/code.c my-editor.dapp
python3 dpm.py approve my-editor.dapp
```

Only approve reviewed code. Restart the VM with the updated catalog and install my-editor in Devil Store. Use the same command with a higher version for updates. To reproduce the shipped binaries use names devil-code and devil-paint with version 2 and sources store/code.c and store/paint.c respectively. Compiler and linker versions affect hashes.

## Writing an app

Include devil.h and implement `void _start(void)`. Use static storage for large buffers. The stack is one page. The ELF can occupy up to 16 mapped pages and 8,160 bytes on disk. There is no C runtime. See the two Store sources for complete event loops.

- Draw a 720 × 468 client using box, label, span, number, button and bitmap. Text cells are 10 × 18. Use RGB values 0xRRGGBB. Submit the entire scene with present. The kernel composites the most recent frame and owns all window chrome.
- next blocks until KEY, DOWN, DRAG, UP or CLOSE. Coordinates are in client pixels. UP ends capture and has no position. Motion can coalesce. Escape switches to Terminal. Use hit for buttons. Handle CLOSE and call quit when ready. The optional closing helper and prompt implement a save dialog.
- save and load transfer one document of 1 to 8,000 bytes. load returns zero when absent and a negative result on error. Save returns one only after the operator volume commits. Validate loaded contents. The kernel derives the filename from package identity and prepends DTWIN001. The guest keeps private document access scoped to the package.

## ABI

DPM mask 1024 selects the original window ABI. Mask 3072 adds the desktop extensions. int 0x80 uses rax 16, rdi buffer pointer, rsi operation. Operation zero waits for an event (kind in bits 0–7, key above bit 7 or x and y in bits 8–23 and 24–39). Other operations encode byte count in the low 16 bits and mode above it. Mode 0 presents, 1 saves and 2 loads. Use syscall 7 to exit.

A frame is at most 18,432 bytes. Each command starts with four little-endian u16 fields x, y, width, height and one u32 color. Height zero selects width bytes of ASCII. A nonzero high color byte on a rectangle selects an integer scale and a following eight-entry RGB32 palette and width × height byte indices. The renderer stops on an invalid extent, truncated record or more than four client areas of drawing.

## Desktop extensions

The SDK builder uses --desktop and removes section metadata after linking. A package requesting --gui alone retains the original ABI. Either format runs independently in ring 3. Use the smallest applicable permission.

- files(4,"") opens the shared root picker. files(5,name) starts Save as. Draw file_panel last and route input to choose. A nonzero result selects an operation. Use transfer(4,0) to read or write_shared(mode,size) after filling io.data. Handle the overwrite prompt before returning to editing.
- Modes 3–8 require a writable 8,024-byte packet. The first 24 bytes hold a filename, followed by 8,000 bytes of data. The modes list (25-byte records), read, create, overwrite, save settings and load settings respectively. The syscall returns one plus the payload length, -1 for failure or -2 on a create collision. The transfer wrapper removes the offset.
- settings stores up to 256 bytes per package in operator home. clipboard copies or pastes up to 2,048 bytes with modes 9 and 10 using a direct buffer and count. Clipboard requests require focus. Ctrl+C and Ctrl+V deliver key values 3 and 22.
- Treat loaded bytes as untrusted. Use shared storage only for non-sensitive files. See store/code.c, store/paint.c and store/pad.c for examples.
