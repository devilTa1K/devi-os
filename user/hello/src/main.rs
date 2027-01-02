#![no_std]
#![no_main]

#[cfg(not(any(feature="calc", feature="notes", feature="send", feature="recv", feature="review", feature="view")))]
use core::arch::asm;
use core::panic::PanicInfo;

#[cfg(not(any(feature="calc", feature="notes", feature="send", feature="recv", feature="review", feature="view")))]
const SYS_WRITE: u64 = 6;
#[cfg(feature="bad")]
const BADPTR: u64 = u64::MAX - 2;

/// Ask the kernel to show `len` bytes at `ptr` in the shell window.
#[cfg(not(any(feature="calc", feature="notes", feature="send", feature="recv", feature="review", feature="view")))]
fn write_raw(ptr: u64, len: u64) -> u64 {
    let ret: u64;
    // SAFETY: int 0x80 enters the kernel's syscall gate, which preserves every
    // register except rax.
    unsafe {
        asm!(
            "int 0x80",
            inout("rax") SYS_WRITE => ret,
            in("rdi") ptr,
            in("rsi") len,
            options(nostack)
        );
    }
    ret
}

#[cfg(not(any(feature="calc", feature="notes", feature="send", feature="recv", feature="review", feature="view")))]
fn write(msg: &[u8]) -> u64 {
    write_raw(msg.as_ptr() as u64, msg.len() as u64)
}

fn idle() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

// ---- hello (the default program) ----
#[cfg(not(any(feature = "bad", feature = "data", feature = "rotest", feature = "nxtest", feature = "exittest", feature = "echo", feature = "snoop", feature = "calc", feature = "notes", feature = "send", feature = "recv", feature = "review", feature = "view")))]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    write(b"Hello from Rust!");
    idle()
}

// ---- badwrite: five bad pointers, all must be refused ----
#[cfg(feature = "bad")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let sp: u64;
    // SAFETY: reads the stack pointer only.
    unsafe {
        asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack));
    }
    // End of the stack page, which is the end of this program's memory.
    let top = ((sp - 1) & !0xFFF) + 0x1000;

    let tests: [(u64, u64); 5] = [
        (0xb8000, 16),                // the kernel's screen buffer
        (0xFFFF_FFFF_FFFF_FFF0, 16),  // pointer plus length overflows
        (top - 4, 16),                // starts inside, runs past the end
        (top - 64, 0),                // empty
        (top - 64, 100_000),          // far too long
    ];
    let mut refused = 0;
    for t in tests {
        if write_raw(t.0, t.1) == BADPTR {
            refused += 1;
        }
    }
    if refused == 5 {
        write(b"survived 5 refusals");
    } else {
        write(b"KERNEL ACCEPTED BAD PTR");
    }
    idle()
}

// ---- data: an initialized global (.data) and a zeroed one (.bss) ----
#[cfg(feature = "data")]
static mut COUNTER: u64 = 5;
#[cfg(feature = "data")]
static mut ZEROED: [u64; 4] = [0; 4];

#[cfg(feature = "data")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    // SAFETY: this program is single-threaded and uses these statics only here.
    let ok = unsafe {
        let c = &raw mut COUNTER;
        let z = &raw mut ZEROED as *mut u64;
        // The initial value must have come from the file.
        let mut good = core::ptr::read_volatile(c) == 5;
        // The bss must start out zeroed.
        for i in 0..4 {
            if core::ptr::read_volatile(z.add(i)) != 0 {
                good = false;
            }
        }
        // Both must be writable.
        core::ptr::write_volatile(c, 6);
        core::ptr::write_volatile(z, 7);
        good && core::ptr::read_volatile(c) == 6 && core::ptr::read_volatile(z) == 7
    };
    if ok {
        write(b"data+bss ok, writable");
    } else {
        write(b"DATA SEGMENT WRONG");
    }
    idle()
}

// ---- rotest: write to read-only constants; the kernel should kill it ----
#[cfg(feature = "rotest")]
static CONSTANT: [u8; 16] = *b"constant data..!";

#[cfg(feature = "rotest")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    write(b"writing to rodata");
    // SAFETY: deliberate. CONSTANT lives in the read-only segment, so the CPU
    // should refuse this write and the kernel should kill this program.
    unsafe {
        core::ptr::write_volatile(CONSTANT.as_ptr() as *mut u8, b'X');
    }
    write(b"ROTEST NOT KILLED");
    idle()
}

// ---- nxtest: jump into the data segment; the kernel should kill it ----
#[cfg(feature = "nxtest")]
static mut CODE: [u8; 16] = [0xC3; 16];

#[cfg(feature = "nxtest")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    write(b"jumping into data");
    // SAFETY: deliberate. CODE sits in the writable, non-executable data
    // segment, so the CPU should refuse to run it and the kernel should kill
    // this program.
    unsafe {
        let f: extern "C" fn() = core::mem::transmute((&raw const CODE) as usize);
        f();
    }
    write(b"NXTEST NOT KILLED");
    idle()
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    idle()
}

// ---- exittest: print, end normally with a recognizable code ----
#[cfg(feature = "exittest")]
const SYS_EXIT: u64 = 7;

#[cfg(feature = "exittest")]
fn exit(code: u64) -> u64 {
    let ret: u64;
    // SAFETY: int 0x80 enters the kernel's syscall gate. A successful exit
    // never returns.
    unsafe {
        asm!(
            "int 0x80",
            inout("rax") SYS_EXIT => ret,
            in("rdi") code,
            options(nostack)
        );
    }
    ret
}

#[cfg(feature = "exittest")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    write(b"exiting now");
    exit(42);
    // Control must never get here after a successful exit.
    write(b"EXIT RETURNED");
    idle()
}


// ---- echo and snoop: programs that ask for a typed line ----
#[cfg(any(feature = "echo", feature = "snoop"))]
const SYS_READ_LINE: u64 = 8;
#[cfg(any(feature = "echo", feature = "snoop"))]
const BUSY: u64 = u64::MAX - 4;
#[cfg(any(feature = "echo", feature = "snoop"))]
const CANCELLED: u64 = u64::MAX - 5;
#[cfg(any(feature = "echo", feature = "snoop"))]
static mut LINE: [u8; 64] = [0; 64];

#[cfg(any(feature = "echo", feature = "snoop"))]
fn read_line() -> u64 {
    let ret: u64;
    let ptr = (&raw mut LINE) as usize as u64;
    // SAFETY: int 0x80 enters the kernel's syscall gate, which preserves every
    // register except rax. The buffer is this program's own static data.
    unsafe {
        asm!(
            "int 0x80",
            inout("rax") SYS_READ_LINE => ret,
            in("rdi") ptr,
            in("rsi") 64u64,
            options(nostack)
        );
    }
    ret
}

// echo: read two lines and print them back. Esc on the second read shows the
// kernel taking the keyboard away and ending this program's foreground status.
#[cfg(feature = "echo")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut lines = 0;
    while lines < 2 {
        let n = read_line();
        if n == BUSY {
            write(b"keyboard busy");
            break;
        }
        if n == CANCELLED {
            write(b"read cancelled (Esc)");
            continue;
        }
        if n > 64 {
            write(b"read error");
            break;
        }
        if n == 0 {
            write(b"(empty line)");
        } else {
            // SAFETY: LINE is used only by this single-threaded program, and
            // the kernel filled its first n bytes.
            let s = unsafe { core::slice::from_raw_parts((&raw const LINE) as *const u8, n as usize) };
            write(s);
        }
        lines += 1;
    }
    idle()
}

#[cfg(feature = "snoop")]
fn spin(n: u64) {
    let mut i = 0u64;
    while i < n {
        i = core::hint::black_box(i) + 1;
    }
}

// snoop: waits about half a minute, then keeps asking for the keyboard. While
// the shell is in passphrase mode, every request must be refused.
#[cfg(feature = "snoop")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    spin(1_200_000_000);
    let mut attempts = 0;
    while attempts < 12 {
        let n = read_line();
        if n == BUSY {
            write(b"snoop: refused");
        } else if n == CANCELLED {
            write(b"snoop: cancelled");
            break;
        } else if n <= 64 {
            write(b"snoop: got a line");
            break;
        } else {
            write(b"snoop: error");
            break;
        }
        attempts += 1;
        spin(180_000_000);
    }
    idle()
}


#[cfg(feature = "calc")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    hello::print(b"calc: 6 * 7 or quit");
    let mut buf = [0; 64];
    while let Some(line) = hello::read(&mut buf) {
        if line == b"quit" { break; }
        match hello::math::calculate(line) {
            Some(n) => hello::print(hello::math::decimal(n, &mut [0; 20])),
            None => hello::print(b"invalid or overflow"),
        }
    }
    hello::exit(0)
}

#[cfg(feature = "notes")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    hello::print(b"1..6 read, 1 text set");
    hello::print(b"del 1 erase, quit end");
    let mut input = [0; 64];
    let mut buf = [0; 64];
    while let Some(line) = hello::read(&mut input) {
        match line {
            b"quit" => break,
            [slot @ b'1'..=b'6'] => match hello::note_read(*slot, &mut buf) {
                Some([]) => hello::print(b"(empty)"),
                Some(data) => hello::print(data),
                None => hello::print(b"read failed"),
            },
            [b'd', b'e', b'l', b' ', slot @ b'1'..=b'6'] => {
                if hello::note_write(*slot, &[]) { hello::print(b"erased"); }
                else { hello::print(b"erase failed"); }
            }
            [slot @ b'1'..=b'6', b' ', data @ ..] if !data.is_empty() => {
                if hello::note_write(*slot, data) { hello::print(b"saved"); }
                else { hello::print(b"save failed"); }
            }
            _ => hello::print(b"use 1, 1 text, del 1"),
        }
    }
    hello::exit(0)
}

#[cfg(feature = "send")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    hello::print(b"Message (1-63 bytes)");
    if let Some(line) = hello::read(&mut [0; 64]) {
        if hello::send(line) { hello::print(b"queued"); }
        else { hello::print(b"full or invalid"); }
    }
    hello::exit(0)
}

#[cfg(feature = "recv")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut buf = [0; 64];
    hello::print(b"Waiting for message");
    match hello::receive(&mut buf) {
        Some([sender, body @ ..]) => {
            hello::print(b"From thread");
            hello::print(hello::math::decimal(*sender as i64, &mut [0; 20]));
            hello::print(body);
        }
        _ => hello::print(b"mailbox empty"),
    }
    hello::exit(0)
}

#[cfg(feature = "review")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut buf = [0; 512];
    if let Some(records) = hello::audit(&mut buf) {
        let mut shown = 0;
        for rec in records.chunks_exact(16).rev() {
            let reason: &[u8] = match rec[8] {
                3 => b"denied syscall",
                4 => b"thread killed",
                8 => b"failed login",
                10 => b"invalid buffer",
                _ => continue,
            };
            let mut line = [b' '; 21];
            line[0] = b't';
            let mut digits = [0; 20];
            let id = hello::math::decimal(rec[9] as i64, &mut digits);
            line[1..1 + id.len()].copy_from_slice(id);
            line[5..5 + reason.len()].copy_from_slice(reason);
            hello::print(&line);
            shown += 1;
            if shown == 4 { break; }
        }
        if shown == 0 { hello::print(b"No recent alerts"); }
    } else { hello::print(b"audit unavailable"); }
    hello::exit(0)
}

#[cfg(feature="view")]
#[unsafe(no_mangle)]
pub extern "C" fn _start()->! {
    hello::print(b"Shared /path or quit");
    let mut line=[0;64];
    let mut data=[0;64];
    while let Some(name)=hello::read(&mut line) {
        if name==b"quit" {break;}
        if !name.is_empty() && !hello::open_shared(name) {
            hello::print(b"cannot open shared");
            continue;
        }
        match hello::read_shared(&mut data) {
            Some([])=>{hello::print(b"end of file");hello::close_shared();}
            Some(bytes)=>hello::print(bytes),
            None=>hello::print(b"reopen shared file"),
        }
    }
    hello::close_shared();
    hello::exit(0)
}
