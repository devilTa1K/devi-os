use crate::{put_char, put_num, put_str, CYAN, GRAY, RED, WHITE};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

// Capability bits. A thread may only make a call if it holds the bit.
pub const CAP_PRINT: u32 = 1 << 0;
pub const CAP_NETWORK: u32 = 1 << 1;
pub const CAP_FILES: u32 = 1 << 2;
pub const CAP_SECRET: u32 = 1 << 3;
pub const CAP_AUDIT: u32 = 1 << 4;
pub const CAP_INPUT: u32 = 1 << 5;
pub const CAP_NOTES: u32 = 1 << 6;
pub const CAP_SEND: u32 = 1 << 7;
pub const CAP_RECEIVE: u32 = 1 << 8;
pub const CAP_SHARED_READ: u32 = 1 << 9;
pub const CAP_ALL: u32 = u32::MAX;

// Syscall numbers (in rax). The argument goes in rdi.
pub const SYS_PRINT: u64 = 1;
pub const SYS_NETWORK: u64 = 2;
pub const SYS_FILES: u64 = 3;
pub const SYS_SANDBOX: u64 = 4;
pub const SYS_LOG_READ: u64 = 5;
pub const SYS_WRITE: u64 = 6;
pub const SYS_EXIT: u64 = 7;
pub const SYS_READ_LINE: u64 = 8;

pub const SYS_NOTE_READ: u64 = 9;
pub const SYS_NOTE_WRITE: u64 = 10;
pub const SYS_SEND: u64 = 11;
pub const SYS_RECEIVE: u64 = 12;
pub const SYS_OPEN: u64 = 13;
pub const SYS_READ: u64 = 14;
pub const SYS_CLOSE: u64 = 15;
pub const SYS_GUI:u64=16;
pub const CAP_DESKTOP:u32=CAP_GUI | (1<<11);
pub const CAP_GUI:u32=1<<10;
pub const FILTER_ALL: u32 = (1 << 17) - 2;

// Results (returned in rax).
pub const OK: u64 = 0;
pub const DENIED: u64 = u64::MAX;
pub const UNKNOWN: u64 = u64::MAX - 1;

static ALLOWED_COUNT: AtomicU64 = AtomicU64::new(0);
static DENIED_COUNT: AtomicU64 = AtomicU64::new(0);
static OUT_POS: AtomicUsize = AtomicUsize::new(0);

pub fn draw_panel() {
    put_str(4, 2, b"-- CAPABILITIES --", CYAN);
    put_str(5, 2, b"App A grants: PRINT", GRAY);
    put_str(6, 2, b"App B grants: none", GRAY);
    put_str(8, 2, b"Allowed calls:", GRAY);
    put_str(9, 2, b"Denied calls:", GRAY);
    put_str(10, 2, b"Last denied:", GRAY);
    put_str(11, 2, b"App A output:", GRAY);
}

/// Make a system call from a kernel thread.
pub fn syscall(num: u64, arg: u64) -> u64 {
    let ret: u64;
    // SAFETY: int 0x80 enters our own handler, which preserves every
    // register except rax and returns with iretq.
    unsafe {
        core::arch::asm!("int 0x80", inout("rax") num => ret, in("rdi") arg);
    }
    ret
}

/// Syscall entry. rax = number, rdi = argument. Saves the caller-saved
/// registers, calls the Rust handler with (number, argument) and returns
/// its result in rax. At entry rsp is 8 mod 16 (CPU frame is 40 bytes);
/// 8 pushes + 8 more bytes makes it 16-aligned for the call.
#[unsafe(naked)]
pub extern "C" fn syscall_entry() {
    core::arch::naked_asm!(
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "sub rsp, 8",
        "mov rdx, rsi",
        "mov rsi, rdi",
        "mov rdi, rax",
        "call {handler}",
        "add rsp, 8",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "iretq",
        handler = sym syscall_handler,
    );
}

extern "C" fn syscall_handler(num: u64, arg: u64, arg2: u64) -> u64 {
    // Stage 9d: the filter runs BEFORE capabilities. A call outside the
    // thread's filter is not an error to return: it kills the thread.
    let filter = match crate::scheduler::current_filter() {
        Some(f) => f,
        None => return DENIED, // fail closed, but never kill on a failed lookup
    };
    if num >= 32 || filter & (1u32 << num) == 0 {
        crate::interrupts::filter_kill();
    }
    if num == SYS_EXIT {
        return crate::interrupts::exit_thread(arg);
    }

    if num == SYS_SANDBOX {
        // Keep only the calls named in `arg`. A filter can shrink, never grow.
        let tid = crate::scheduler::current_id();
        return match crate::scheduler::narrow_filter(arg as u32) {
            Some(new) => {
                crate::audit::record(crate::audit::SANDBOX, tid as u8, new as u64);
                OK
            }
            None => DENIED,
        };
    }
    let (needed, name): (u32, &[u8; 8]) = match num {
        SYS_GUI => (CAP_GUI, b"WINDOW  "),
        SYS_PRINT => (CAP_PRINT, b"PRINT   "),
        SYS_NETWORK => (CAP_NETWORK, b"NETWORK "),
        SYS_FILES => (crate::fs::required_cap(arg), b"FILES   "),
        SYS_LOG_READ => (CAP_AUDIT, b"AUDITLOG"),
        SYS_WRITE => (CAP_PRINT, b"WRITE   "),
        SYS_READ_LINE => (CAP_INPUT, b"INPUT   "),
        SYS_NOTE_READ | SYS_NOTE_WRITE => (CAP_NOTES, b"NOTES   "),
        SYS_SEND => (CAP_SEND, b"SEND    "),
        SYS_OPEN | SYS_READ | SYS_CLOSE => (CAP_SHARED_READ, b"SHARED  "),
        SYS_RECEIVE => (CAP_RECEIVE, b"RECEIVE "),
        _ => return UNKNOWN,
    };

    // Fail closed: if capabilities can't be read, the caller has none.
    let caps = crate::scheduler::current_caps();

    if caps & needed == 0 {
        let n = DENIED_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
        put_num(9, 17, n, RED);
        put_str(10, 15, name, RED);
        let tid = crate::scheduler::current_id();
        crate::audit::record_denial(tid, num);
        if num == SYS_FILES {
            crate::fs::note_denied(tid, arg);
        }
        return DENIED;
    }

    let n = ALLOWED_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    put_num(8, 17, n, WHITE);
    if num == SYS_GUI {return crate::appwin::call(arg,arg2);}
    if num == SYS_FILES {
        return crate::fs::read(crate::scheduler::current_id(), arg);
    }

    if num == SYS_CLOSE {
        crate::files::close_reader(crate::scheduler::current_id());
        return OK;
    }
    if matches!(num, SYS_NOTE_READ | SYS_NOTE_WRITE | SYS_SEND | SYS_RECEIVE | SYS_OPEN | SYS_READ) {
        return packet_call(num, arg, arg2);
    }
    if num == SYS_READ_LINE {
        return read_line_call(arg, arg2);
    }

    if num == SYS_WRITE {
        return write_from_user2(arg, arg2);
    }

    if num == SYS_LOG_READ {
        return log_read2(arg, arg2);
    }

    if num == SYS_PRINT {
        // Validate the untrusted argument: printable ASCII only.
        let ch = arg as u8;
        if ch == b'?' {
            let c = CONTROL_HITS.fetch_add(1, Ordering::Relaxed) + 1;
            put_num(0, 47, c, CYAN);
            put_str(0, 24, b"Control (should climb):", CYAN);
        }
        if ch == b'!' {
            let b = ISO_BREACHES.fetch_add(1, Ordering::Relaxed) + 1;
            put_num(0, 10, b, RED);
            put_str(0, 2, b"Isolation breaches:", RED);
        }
        if arg < 128 && ch.is_ascii_graphic() {
            let pos = OUT_POS.fetch_add(1, Ordering::Relaxed) % 24;
            put_char(12, 2 + pos, ch, CYAN);
        }
    }
    OK
}








pub const BADPTR_RESULT: u64 = u64::MAX - 2;
static BADPTR_COUNT: AtomicU64 = AtomicU64::new(0);
static LOG_READS_OK: AtomicU64 = AtomicU64::new(0);

/// Reject an untrusted pointer: log it (sampled) and report the failure.
/// Nothing was written, and the caller is not killed.
fn reject(ptr: u64) -> u64 {
    let n = BADPTR_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if n <= 8 || n % 512 == 0 {
        let tid = crate::scheduler::current_id();
        crate::audit::record(crate::audit::BADPTR, tid as u8, ptr);
    }
    BADPTR_RESULT
}

/// SYS_LOG_READ: copy the newest audit records into the caller's buffer.
/// rdi = pointer, rsi = length in bytes. The pointer is UNTRUSTED. The whole
/// range must lie inside the caller's own writable stack page.
fn log_read(ptr: u64, len: u64) -> u64 {
    let (start, end) = match crate::scheduler::current_user_buffer() {
        Some(r) => r,
        None => return DENIED,
    };
    let rec = crate::audit::REC_SIZE as u64;
    let stop = match ptr.checked_add(len) {
        Some(s) => s,
        None => return reject(ptr),
    };
    if len < rec || len > 4096 || ptr < start || stop > end {
        return reject(ptr);
    }
    let copied = crate::audit::copy_to_user(ptr, (len / rec) as usize) as u64;
    let ok = LOG_READS_OK.fetch_add(1, Ordering::Relaxed) + 1;
    put_num(7, 14, ok, WHITE);
    put_str(7, 2, b"Log reads ok:", GRAY);
    copied
}








/// Counts '!' prints. Only the isolation proof apps (M and N) print one,
/// and only if their marker was overwritten by another process.
static ISO_BREACHES: AtomicU64 = AtomicU64::new(0);


/// Counts '?' prints from the shared-page control apps (P and Q). It SHOULD climb.
static CONTROL_HITS: AtomicU64 = AtomicU64::new(0);


/// SYS_WRITE: show text from the caller's own memory in the shell window.
/// rdi = pointer, rsi = length (1..=64). The pointer is UNTRUSTED: the whole
/// range must lie inside the caller's own two user pages. This is the first
/// copy from user memory into the kernel.
fn write_from_user(ptr: u64, len: u64) -> u64 {
    let (start, end) = match crate::scheduler::current_user_region() {
        Some(r) => r,
        None => return DENIED,
    };
    let stop = match ptr.checked_add(len) {
        Some(s) => s,
        None => return reject(ptr),
    };
    if len == 0 || len > 64 || ptr < start || stop > end {
        return reject(ptr);
    }
    let mut buf = [0u8; 64];
    let n = len as usize;
    crate::memory::with_user_access(|| {
        for i in 0..n {
            // SAFETY: the whole range was validated above to lie inside the
            // caller's own mapped user pages, and we are inside the stac/clac
            // window, so each byte read is valid.
            buf[i] = unsafe { core::ptr::read_volatile((ptr as usize + i) as *const u8) };
        }
    });
    crate::shell::program_out(crate::scheduler::current_id(), &buf[..n]);
    OK
}





/// SYS_LOG_READ, checked against the thread's registered ranges: the buffer
/// must lie entirely inside one WRITABLE range that belongs to the caller.
fn log_read2(ptr: u64, len: u64) -> u64 {
    let rec = crate::audit::REC_SIZE as u64;
    if len < rec || len > 4096 || !crate::scheduler::user_range_ok(ptr, len, true) {
        return reject(ptr);
    }
    let copied = crate::audit::copy_to_user(ptr, (len / rec) as usize) as u64;
    let ok = LOG_READS_OK.fetch_add(1, Ordering::Relaxed) + 1;
    put_num(7, 14, ok, WHITE);
    put_str(7, 2, b"Log reads ok:", GRAY);
    copied
}

/// SYS_WRITE, checked against the thread's registered ranges: the source must
/// lie entirely inside one range that belongs to the caller (readable is enough).
fn write_from_user2(ptr: u64, len: u64) -> u64 {
    if len == 0 || len > 64 || !crate::scheduler::user_range_ok(ptr, len, false) {
        return reject(ptr);
    }
    let mut buf = [0u8; 64];
    let n = len as usize;
    crate::memory::with_user_access(|| {
        for i in 0..n {
            // SAFETY: the whole range was validated above to lie inside one of
            // the caller's own registered (mapped) ranges, and we are inside
            // the stac/clac window, so each byte read is valid.
            buf[i] = unsafe { core::ptr::read_volatile((ptr as usize + i) as *const u8) };
        }
    });
    crate::shell::program_out(crate::scheduler::current_id(), &buf[..n]);
    OK
}






pub const BUSY: u64 = u64::MAX - 4;
pub const CANCELLED: u64 = u64::MAX - 5;

/// SYS_READ_LINE: wait for a typed line and copy it into the caller's own
/// writable buffer. rdi = pointer, rsi = capacity (1..=64). The pointer is
/// UNTRUSTED: it is checked before the wait and again before the copy. The
/// kernel decides who may take the keyboard (see input.rs); a refusal returns
/// BUSY, and Esc returns CANCELLED.
fn read_line_call(ptr: u64, cap: u64) -> u64 {
    if cap == 0 || cap > 64 || !crate::scheduler::user_range_ok(ptr, cap, true) {
        return reject(ptr);
    }
    let tid = crate::scheduler::current_id();
    if !crate::input::begin_read(tid) {
        crate::audit::record_denial(tid, SYS_READ_LINE);
        return BUSY;
    }

    // Wait for the line. Interrupts are on while waiting, so the timer keeps
    // switching threads and the keyboard task can finish the line.
    let mut line = [0u8; 64];
    x86_64::instructions::interrupts::enable();
    let result = loop {
        if let Some(r) = crate::input::poll(tid, &mut line) {
            break r;
        }
        x86_64::instructions::hlt();
    };
    x86_64::instructions::interrupts::disable();

    match result {
        crate::input::ReadResult::Cancelled => CANCELLED,
        crate::input::ReadResult::Line(n) => {
            // Never trust a check made before a wait: look again.
            if !crate::scheduler::user_range_ok(ptr, cap, true) {
                return reject(ptr);
            }
            let k = if (n as u64) < cap { n } else { cap as usize };
            crate::memory::with_user_access(|| {
                for i in 0..k {
                    // SAFETY: the whole buffer was validated above to lie in
                    // one writable range of the caller, and we are inside the
                    // stac/clac window, so each byte write is valid.
                    unsafe {
                        core::ptr::write_volatile((ptr as usize + i) as *mut u8, line[i]);
                    }
                }
            });
            k as u64
        }
    }
}






/// Accept one bounded packet. Note reads take the slot in byte zero and
/// replace the buffer. Receive returns a kernel-supplied sender byte.
fn packet_call(num: u64, ptr: u64, len: u64) -> u64 {
    let output = matches!(num, SYS_NOTE_READ | SYS_RECEIVE | SYS_READ);
    if len == 0 || len > 64 || (output && len != 64)
        || !crate::scheduler::user_range_ok(ptr, len, output) {
        return reject(ptr);
    }
    let mut buf = [0u8; 64];
    let n = len as usize;
    if num != SYS_RECEIVE && num != SYS_READ {
        let size = if output { 1 } else { n };
        crate::memory::with_user_access(|| {
            // SAFETY: one validated caller range, no wait or context switch.
            unsafe { core::ptr::copy_nonoverlapping(ptr as *const u8, buf.as_mut_ptr(), size); }
        });
    }
    let tid = crate::scheduler::current_id() as u8;
    let result = match num {
        SYS_NOTE_READ => crate::services::read(&mut buf),
        SYS_NOTE_WRITE => crate::services::write(&buf[..n]),
        SYS_SEND => crate::services::send(tid, &buf[..n]),
        SYS_OPEN => crate::files::open_reader(tid as usize, &buf[..n]),
        SYS_READ => crate::files::read_chunk(tid as usize, &mut buf),
        SYS_RECEIVE => {
            // A sleeping receiver never holds a queue lock or an open SMAP
            // window. Revalidate its destination after every scheduling gap.
            let until=crate::interrupts::ticks().saturating_add(18*12);
            loop {
                if !crate::services::channel_active(tid as usize) {break None;}
                if !crate::scheduler::user_range_ok(ptr,len,true) {return reject(ptr);}
                if let Some(n)=crate::services::receive(tid as usize,&mut buf) {break Some(n);}
                if crate::interrupts::ticks()>=until {break None;}
                x86_64::instructions::interrupts::enable_and_hlt();
                x86_64::instructions::interrupts::disable();
            }
        }
        _ => None,
    };
    let Some(count) = result else {
        if num == SYS_NOTE_WRITE {
            crate::shell::program_out(tid as usize, crate::services::status());
        }
        return BUSY;
    };
    if output && count > 0 {
        if count > n { return reject(ptr); }
        crate::memory::with_user_access(|| {
            // SAFETY: a validated writable range of at least count bytes.
            unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), ptr as *mut u8, count); }
        });
    }
    // Record the operation, never the note or message text.
    crate::audit::record(crate::audit::SERVICE, tid, num);
    count as u64
}
