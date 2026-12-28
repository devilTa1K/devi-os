//! Keyboard-operated VGA desktop. While open, the console continues to render
//! into a shadow buffer. No framebuffer driver or heap allocation is needed.
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering::Relaxed};
use x86_64::instructions::interrupts::without_interrupts;

static OPEN: AtomicBool = AtomicBool::new(false);
static TAB: AtomicUsize = AtomicUsize::new(0);
static BACK: [AtomicU16; 2000] = [const { AtomicU16::new(0) }; 2000];

pub fn redirect(index: usize, ch: u8, color: u8) -> bool {
    if !OPEN.load(Relaxed) { return false; }
    BACK[index].store(u16::from_le_bytes([ch, color]), Relaxed);
    true
}

fn paint(row: usize, col: usize, text: &[u8], color: u8) {
    if row >= 25 || col >= 80 { return; }
    for (x, &ch) in text.iter().take(80 - col).enumerate() {
        // SAFETY: each cell is inside the mapped text buffer.
        unsafe {
            let p = crate::VGA.add((row * 80 + col + x) * 2);
            p.write_volatile(ch);
            p.add(1).write_volatile(color);
        }
    }
}

fn number(row: usize, mut n: u64) {
    let mut buf = [b' '; 20];
    for digit in buf.iter_mut().rev() {
        *digit = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 { break; }
    }
    paint(row, 48, &buf, 0x1f);
}

fn draw() {
    let tab = TAB.load(Relaxed);
    for row in 0..25 { paint(row, 0, &[b' '; 80], 0x10); }
    paint(1, 3, b"DEVILTALK    /    WORKSPACE", 0x1b);
    paint(1, 57, b"QEMU  x86_64", 0x17);
    for (i, title) in [b" 1  Apps    ", b" 2  System  ", b" 3  Audit   "].iter().enumerate() {
        paint(4 + 3*i, 3, &title[..], if i == tab { 0x30 } else { 0x17 });
    }
    for row in 3..21 {
        paint(row, 18, b"|", 0x13);
        paint(row, 75, b"|", 0x13);
    }
    match tab {
        0 => {
            paint(4, 22, b"APPLICATIONS    /    select a letter", 0x1b);
            for (i, label) in [b"C    Calculator" as &[u8], b"N    Notes", b"E    Echo",
                b"S    Send message", b"R    Receive message", b"A    Review alerts"].iter().enumerate() {
                paint(7 + i * 2, 24, label, 0x1f);
            }
        }
        1 => {
            let (total, live) = crate::scheduler::thread_stats();
            for (i, (key, value)) in [
                (b"Threads started" as &[u8], total as u64), (b"Live", live as u64),
                (b"Reaped", crate::scheduler::reaped_total()),
                (b"Free frames", crate::memory::frames_free() as u64),
                (b"Ticks", crate::interrupts::ticks()),
            ].iter().enumerate() {
                paint(5 + i * 2, 24, key, 0x1b);
                number(5 + i * 2, *value);
            }
            paint(17, 24, crate::services::status(), 0x1f);
        }
        _ => {
            paint(4, 22, b"RECENT AUDIT EVENTS    /    newest first", 0x1b);
            for i in 0..12 {
                if let Some((line, warning)) = crate::audit::newest_line(i) {
                    paint(6 + i, 24, &line, if warning { 0x1e } else { 0x1f });
                }
            }
        }
    }
    paint(23, 3, b"1-3  Switch view      Space  Refresh      Esc  Back to shell", 0x1b);
}

pub fn open() {
    without_interrupts(|| {
        for (i, cell) in BACK.iter().enumerate() {
            // SAFETY: 2000 aligned cells in the mapped VGA text page.
            cell.store(unsafe { (crate::VGA as *const u16).add(i).read_volatile() }, Relaxed);
        }
        TAB.store(0, Relaxed);
        OPEN.store(true, Relaxed);
        draw();
    });
}

pub fn close() {
    without_interrupts(|| {
        if OPEN.swap(false, Relaxed) {
            for (i, cell) in BACK.iter().enumerate() {
                // SAFETY: same bounded, aligned page as in open().
                unsafe { (crate::VGA as *mut u16).add(i).write_volatile(cell.load(Relaxed)); }
            }
        }
    });
}

pub fn handle(c: char) -> bool {
    if !OPEN.load(Relaxed) { return false; }
    if c == '\u{1b}' {
        close();
        return false; // shell must still process Esc
    }
    if ('1'..='3').contains(&c) { TAB.store(c as usize - '1' as usize, Relaxed); }
    if TAB.load(Relaxed) == 0 {
        let name: &[u8] = match c.to_ascii_lowercase() {
            'c' => b"calc", 'n' => b"notes", 'e' => b"echo", 's' => b"send",
            'r' => b"recv", 'a' => b"review", _ => b"",
        };
        if !name.is_empty() {
            close();
            crate::shell::run_program(name);
            return true;
        }
    }
    without_interrupts(draw);
    true
}
