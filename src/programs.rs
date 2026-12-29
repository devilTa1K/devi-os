//! Programs compiled into the kernel image. Until there is a disk (M2),
//! "installing" a program means rebuilding the kernel with its binary.
//! Build the binaries first with build-user.ps1.

/// Trusted build-time manifest. The image cannot request additional permissions.
pub struct Program {
    pub name: &'static [u8],
    pub image: &'static [u8],
    pub caps: u32,
    /// true: an ELF file (validated, then loaded by segment).
    /// false: a flat binary (one code page plus one stack page).
    pub elf: bool,
}

/// Where flat binaries are loaded. It must match user/hello/link.ld.
pub const PROGRAM_BASE: u64 = 0x5555_1000_0000;

use crate::syscall::{CAP_PRINT, CAP_INPUT, CAP_NOTES, CAP_SEND, CAP_RECEIVE, CAP_AUDIT};

pub static PROGRAMS: [Program; 15] = [
    Program { name: b"calc", image: include_bytes!("../user/hello/calc.elf"), caps: CAP_PRINT | CAP_INPUT, elf: true },
    Program { name: b"notes", image: include_bytes!("../user/hello/notes.elf"), caps: CAP_PRINT | CAP_INPUT | CAP_NOTES, elf: true },
    Program { name: b"send", image: include_bytes!("../user/hello/send.elf"), caps: CAP_PRINT | CAP_INPUT | CAP_SEND, elf: true },
    Program { name: b"recv", image: include_bytes!("../user/hello/recv.elf"), caps: CAP_PRINT | CAP_RECEIVE, elf: true },
    Program { name: b"review", image: include_bytes!("../user/hello/review.elf"), caps: CAP_PRINT | CAP_AUDIT, elf: true },
    Program { name: b"echo", image: include_bytes!("../user/hello/echo.elf"), caps: crate::syscall::CAP_PRINT | crate::syscall::CAP_INPUT, elf: true },
    Program { name: b"snoop", image: include_bytes!("../user/hello/snoop.elf"), caps: crate::syscall::CAP_PRINT | crate::syscall::CAP_INPUT, elf: true },
    Program { name: b"exittest", image: include_bytes!("../user/hello/exittest.elf"), caps: crate::syscall::CAP_PRINT, elf: true },
    Program {
        name: b"hello",
        image: include_bytes!("../user/hello/hello.bin"),
        caps: crate::syscall::CAP_PRINT,
        elf: false,
    },
    Program {
        name: b"badwrite",
        image: include_bytes!("../user/hello/badwrite.bin"),
        caps: crate::syscall::CAP_PRINT,
        elf: false,
    },
    Program {
        name: b"helloelf",
        image: include_bytes!("../user/hello/hello_seg.elf"),
        caps: crate::syscall::CAP_PRINT,
        elf: true,
    },
    Program {
        name: b"data",
        image: include_bytes!("../user/hello/data.elf"),
        caps: crate::syscall::CAP_PRINT,
        elf: true,
    },
    Program {
        name: b"rotest",
        image: include_bytes!("../user/hello/rotest.elf"),
        caps: crate::syscall::CAP_PRINT,
        elf: true,
    },
    Program {
        name: b"nxtest",
        image: include_bytes!("../user/hello/nxtest.elf"),
        caps: crate::syscall::CAP_PRINT,
        elf: true,
    },
    Program { name: b"view", image: include_bytes!("../user/hello/view.elf"), caps: CAP_PRINT | CAP_INPUT | crate::syscall::CAP_SHARED_READ, elf:true },
];

pub fn find(name: &[u8]) -> Option<&'static Program> {
    PROGRAMS.iter().find(|p| p.name == name)
}

/// Start a program in its own address space.
pub fn run(p: &Program) -> bool {

    // Only accept entries from the embedded table, with least-privilege grants.
    let Some(index) = PROGRAMS.iter().position(|entry| core::ptr::eq(entry, p)) else {
        return false;
    };
    let allowed = match p.name {
        b"view" => CAP_PRINT | CAP_INPUT | crate::syscall::CAP_SHARED_READ,
        b"notes" => CAP_PRINT | CAP_INPUT | CAP_NOTES,
        b"send" => CAP_PRINT | CAP_INPUT | CAP_SEND,
        b"recv" => CAP_PRINT | CAP_RECEIVE,
        b"review" => CAP_PRINT | CAP_AUDIT,
        b"echo" | b"snoop" | b"calc" => CAP_PRINT | CAP_INPUT,
        _ => CAP_PRINT,
    };
    if index >= u8::MAX as usize || p.caps != allowed {
        return false;
    }
    let id = index as u8;
    if p.elf {
        return match crate::loader::load(p.image, p.caps, id) {
            Ok(()) => true,
            Err(e) => {
                crate::shell::note_error(e.name());
                false
            }
        };
    }
    let start = p.image.as_ptr() as usize;
    let end = start + p.image.len();
    let digest = crate::audit::image_digest(p.image);
    crate::scheduler::spawn_flat(start, end, p.caps, PROGRAM_BASE, Some((id, digest)))
}


