use crate::audit;
use crate::auth;
use crate::fs;
use crate::syscall::{CAP_FILES, CAP_SECRET};
use crate::{put_char, put_str, CYAN, GRAY, INPUT_COL, INPUT_ROW, RED, WHITE};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use spin::Mutex;

const GREEN: u8 = 0x0A;
const MAX: usize = 64;

// Output window: rows 17..=20, columns 26..53.
const OUT_COL: usize = 26;
const OUT_WIDTH: usize = 27;
const OUT_FIRST: usize = 17;
const OUT_LAST: usize = 20;

static HISTORY: Mutex<crate::history::History> = Mutex::new(crate::history::History::new());
static INPUT: Mutex<([u8; MAX], usize)> = Mutex::new(([0; MAX], 0));
static OUT_ROW: AtomicUsize = AtomicUsize::new(OUT_FIRST);

/// Login and grant share the masked prompt and failure counter.
static ANALYST_PENDING: AtomicBool = AtomicBool::new(false);
static ANALYST: AtomicBool = AtomicBool::new(false);
static LOGIN_PENDING: AtomicBool = AtomicBool::new(false);
static SESSION_UNTIL: AtomicU64 = AtomicU64::new(0);
const SESSION_TICKS: u64 = 18 * 300;
static AWAITING: AtomicBool = AtomicBool::new(false);
static FAILS: AtomicU32 = AtomicU32::new(0);
/// grant is locked until this tick count (about 18 ticks per second).
static LOCKED_UNTIL: AtomicU64 = AtomicU64::new(0);
const LOCKOUT_TICKS: u64 = 540;

/// The console shell starts with FILES only. SECRET must be granted, and
/// every grant and revoke is written to the audit log.
static SHELL_CAPS: AtomicU32 = AtomicU32::new(CAP_FILES);

pub(crate) fn clear_output() {
    for r in OUT_FIRST..=OUT_LAST {
        for c in 0..OUT_WIDTH {
            put_char(r, OUT_COL + c, b' ', GRAY);
        }
    }
    OUT_ROW.store(OUT_FIRST, Ordering::Relaxed);
}

/// Print one line in the output window. Longer text is cut; only printable
/// ASCII is drawn, so file contents cannot inject odd characters.
pub(crate) fn out(s: &[u8], color: u8) {
    let row = OUT_ROW.load(Ordering::Relaxed);
    if row > OUT_LAST {
        return;
    }
    for c in 0..OUT_WIDTH {
        let ch = if c < s.len() && (0x20..0x7f).contains(&s[c]) { s[c] } else { b' ' };
        put_char(row, OUT_COL + c, ch, color);
    }
    OUT_ROW.store(row + 1, Ordering::Relaxed);
}

fn draw_input(buf: &[u8; MAX], len: usize) {
    for i in 0..MAX {
        let (ch, color) = if i < len {
            (if AWAITING.load(Ordering::Relaxed) { b'*' } else { buf[i] }, WHITE)
        } else if i == len {
            (b'_', CYAN)
        } else {
            (b' ', WHITE)
        };
        put_char(INPUT_ROW, INPUT_COL + i, ch, color);
    }
}

pub fn init() {
    // Replace the Stage 7 hint line and the old input label.
    for c in 2..78 {
        put_char(2, c, b' ', GRAY);
    }
    put_str(2, 2, b"Shell: help  apps  desk  disk  ps", CYAN);
    put_str(21, 2, b"Shell: type help, then press Enter", GRAY);
    clear_output();
    put_char(17, 53, b' ', GRAY);
    for c in 53..=56 {
        put_char(18, c, b' ', GRAY);
    }
    out(b"shell ready. try: help", GREEN);
    let g = INPUT.lock();
    draw_input(&g.0, g.1);
}

pub(crate) fn auth_prompt() -> bool {
    AWAITING.load(Ordering::Relaxed)
}

/// Called by the keyboard task for every decoded character.
pub fn handle_char(c: char) {
    if crate::gui::handle(c) || crate::desktop::handle(c) || crate::input::handle(c) {
        return;
    }
    if !auth_prompt() && matches!(c,'\u{2191}'|'\u{2193}'|'\t') {
        if crate::files::private() && !session_active() {
            let mut g=INPUT.lock();
            *g=([0;MAX],0);
            draw_input(&g.0,0);
            clear_output();
            out(b"expired: draft cleared",RED);
            return;
        }
        let mut g=INPUT.lock();
        if c=='\t' { crate::history::complete(&mut g); }
        else { HISTORY.lock().recall(&mut g, c=='\u{2191}'); }
        draw_input(&g.0,g.1);
        return;
    }
    match c {
        '\n' => {
            let (line, len) = {
                let mut g = INPUT.lock();
                let copy = (g.0, g.1);
                g.1 = 0;
                g.0 = [0u8; MAX];
                copy
            };
            draw_input(&[0u8; MAX], 0);
            if AWAITING.swap(false, Ordering::Relaxed) {
                crate::input::leave_passphrase();
                finish_grant(&line[..len]);
            } else {
                HISTORY.lock().submit((line,len));
                run(&line[..len]);
            }
        }
        '\u{8}' => {
            let mut g = INPUT.lock();
            if g.1 > 0 {
                g.1 -= 1;
                let l = g.1;
                g.0[l] = 0;
            }
            draw_input(&g.0, g.1);
        }
        c if c.is_ascii() && !c.is_ascii_control() => {
            let mut g = INPUT.lock();
            if g.1 < MAX {
                let l = g.1;
                g.0[l] = c as u8;
                g.1 = l + 1;
            }
            draw_input(&g.0, g.1);
        }
        _ => {}
    }
}

fn run(line: &[u8]) {
    // Keep file payloads intact, but tolerate spaces around a command name.
    let line = line.trim_ascii_start();
    crate::wan::new_command();
    if line.is_empty() {
        return;
    }
    clear_output();

    // Split "command argument" at the first space.
    let mut split = line.len();
    for (i, &b) in line.iter().enumerate() {
        if b == b' ' {
            split = i;
            break;
        }
    }
    let cmd = &line[..split];
    let mut arg: &[u8] = if split < line.len() { &line[split + 1..] } else { &line[..0] };
    while !arg.is_empty() && arg[0] == b' ' {
        arg = &arg[1..];
    }

    let was_private = crate::files::private();
    let signed_in = session_active();
    if was_private && !signed_in {
        out(b"expired: command cancelled", RED);
        return;
    }
    let operator = signed_in && !ANALYST.load(Ordering::Relaxed);
    if cmd == b"export" && !signed_in {
        audit::record(audit::SESSION, 0, 3);
        out(b"login needed for export", RED);
        return;
    }
    if matches!(cmd, b"tamper" | b"repair" | b"forge" | b"smaptest" | b"overflow")
        && !operator {
        audit::record(audit::SESSION, 0, 3);
        out(b"operator only: login", RED);
        return;
    }
    match cmd {
        b"login" => {
            if signed_in { out(b"logout before switching", GRAY); }
            else if arg == b"analyst" && !cfg!(has_analyst) {
                out(b"analyst not configured", RED);
            } else if matches!(arg, b"" | b"operator" | b"analyst") {
                begin_grant(true, arg == b"analyst");
            } else { out(b"login operator|analyst", GRAY); }
        }
        b"logout" => {
            end_session(0);
            out(b"guest: SECRET revoked", GREEN);
        }
        b"whoami" => {
            if operator { out(b"operator", GREEN); }
            else if signed_in { out(b"analyst", CYAN); }
            else { out(b"guest", GRAY); }
            caps();
        }
        b"uptime" => out(&label_num(b"ticks: ", crate::interrupts::ticks()), CYAN),
        b"help2" => {
            out(b"login logout whoami uptime", WHITE);
            out(b"net wan fshelp dpm store", WHITE);
            out(b"admin: tamper repair forge", GRAY);
            out(b"smaptest overflow: halt", RED);
        }
        b"history" => {
            let h=HISTORY.lock();
            for entry in h.recent().take(4) { out(entry,WHITE); }
        }
        b"dfir" => crate::soc::command(b"dfir",signed_in),
        b"soc" => crate::soc::command(arg,signed_in),
        b"case" => crate::forensics::command(arg,signed_in),
        b"shield" => crate::shield::command(arg,signed_in),
        b"help" => help(),
        b"wan" | b"https" | b"get" | b"udp" | b"resolve" | b"dhcp" | b"reply" => crate::wan::command(cmd, arg, operator),
        b"net" => network(arg, operator),
        b"home" if signed_in => crate::files::select_home(!operator),
        b"home" => out(b"login required for home", RED),
        b"shared" => { crate::files::shared(); out(b"shared files", CYAN); }
        b"lsrom" => { ls(); out(b"note1..note6 (shared)", CYAN); }
        b"fshelp" => {
            out(b"ls cd pwd mkdir rmdir stat", WHITE);
            out(b"put append cat touch rm", WHITE);
            out(b"cp mv hex dump home shared", WHITE);
            out(b"ls/cat/dump PATH [offset]", GRAY);
        }
        b"cat" | b"put" | b"rm" if !crate::files::private() && matches!(arg.split(|&c| c == b' ').next(),
            Some([b'n',b'o',b't',b'e',b'1'..=b'6'])) => note_file(cmd, arg),
        b"cat" if !crate::files::private() && fs::find(arg).is_some() => cat(arg),
        b"ls" | b"cd" | b"pwd" | b"stat" | b"mkdir" | b"touch" | b"append" | b"cat"
        | b"put" | b"rm" | b"rmdir" | b"cp" | b"mv" | b"fs" | b"hex" | b"dump"
            => crate::files::command(cmd, arg),
        b"log" | b"logs" => show_log(),
        _ if cmd.eq_ignore_ascii_case(b"log") => show_log(),
        b"caps" => caps(),
        b"grant" => change_cap(arg, true),
        b"revoke" => change_cap(arg, false),
        b"tamper" => {
            audit::tamper();
            out(b"log entry forged (demo)", RED);
            out(b"watch the Chain line", GRAY);
        }
        b"repair" => {
            audit::repair();
            out(b"forged edit undone", GREEN);
        }
        b"smaptest" => smaptest(),
        b"overflow" => overflow(),
        b"dpm" => crate::dpm::command(arg),
        b"store" => crate::gui::open_store(),
        b"run" => run_program(arg),
        b"mem" => mem_command(),
        b"mem2" => mem2_command(),
        b"disk" => out(crate::services::status(), CYAN),
        b"desk" | b"gui" => crate::gui::open(),
        b"textdesk" if !crate::video::active() => crate::desktop::open(),
        b"textdesk" => out(b"Text mode after reboot", GRAY),
        b"apps" => {
            out(b"echo calc notes send recv", WHITE);
            out(b"review hello helloelf data", WHITE);
            out(b"rotest nxtest badwrite", WHITE);
            out(b"exittest snoop view", WHITE);
        }
        b"ps" => ps_command(arg),
        b"kill" => kill_command(arg),
        b"threads" => threads_command(),
        b"stress" => stress_command(arg),
        b"leaktest" => leaktest_command(),
        b"export" => {
            audit::export_all();
            out(b"audit log re-sent to", GREEN);
            out(b"COM1 (serial.log)", GRAY);
        }
        b"forge" => {
            audit::forge();
            out(b"log forged AND rehashed", RED);
            out(b"in-kernel check: green", RED);
            out(b"run export; host will see", GRAY);
        }
        b"clear" => {}
        _ => {
            out(b"unknown command", RED);
            out(b"type help", GRAY);
        }
    }
}

fn help() {
    out(b"apps run <name> disk help2", WHITE);
    out(b"desk soc shield case grant", WHITE);
    out(b"ps [tid] kill <tid> export", WHITE);
    out(b"ls cat log caps mem threads", WHITE);
}

fn ls() {
    let caps = SHELL_CAPS.load(Ordering::Relaxed);
    for i in 0..fs::count() {
        let (name, needs) = fs::info(i);
        let mut line = [b' '; OUT_WIDTH];
        let n = name.len().min(12);
        line[..n].copy_from_slice(&name[..n]);
        let tag: &[u8] = if needs == CAP_SECRET { b"SECRET" } else { b"FILES" };
        line[13..13 + tag.len()].copy_from_slice(tag);
        let can = caps & needs != 0;
        let flag: &[u8] = if can { b"ok" } else { b"no" };
        line[21..23].copy_from_slice(flag);
        out(&line, if can { WHITE } else { RED });
    }
}

fn cat(arg: &[u8]) {
    if arg.is_empty() {
        out(b"usage: cat <file>", GRAY);
        return;
    }
    let idx = match fs::find(arg) {
        Some(i) => i,
        None => {
            out(b"no such file", RED);
            return;
        }
    };

    // The same per-file capability rule that applies to apps.
    if SHELL_CAPS.load(Ordering::Relaxed) & fs::required_cap(idx) == 0 {
        fs::note_denied(0, idx);
        audit::record(audit::DENY, 0, 3);
        out(b"DENIED: missing capability", RED);
        out(b"(logged to audit)", GRAY);
        return;
    }

    let _ = fs::read(0, idx);
    let name = fs::info(idx as usize).0;
    let mut head = [b' '; OUT_WIDTH];
    head[0..3].copy_from_slice(b"-- ");
    let n = name.len().min(12);
    head[3..3 + n].copy_from_slice(&name[..n]);
    head[3 + n..6 + n].copy_from_slice(b" --");
    out(&head, CYAN);
    for chunk in fs::data(idx).chunks(OUT_WIDTH).take(2) {
        out(chunk, WHITE);
    }
}

fn show_log() {
    let mut any = false;
    for n in 0..4 {
        if let Some((line, security_event)) = audit::newest_line(n) {
            any = true;
            out(&line, if security_event { RED } else { GRAY });
        }
    }
    if !any {
        out(b"log is empty", GRAY);
    }
}

fn caps() {
    let c = SHELL_CAPS.load(Ordering::Relaxed);
    out(b"shell capabilities:", CYAN);
    let files: &[u8] = if c & CAP_FILES != 0 { b"FILES   yes" } else { b"FILES   no " };
    let secret: &[u8] = if c & CAP_SECRET != 0 { b"SECRET  yes" } else { b"SECRET  no " };
    out(files, WHITE);
    out(secret, WHITE);
}

fn change_cap(arg: &[u8], grant: bool) {
    if arg != &b"secret"[..] {
        out(b"usage: grant secret", GRAY);
        out(b"       revoke secret", GRAY);
        return;
    }
    if grant && ANALYST.load(Ordering::Relaxed) {
        out(b"logout before grant", RED);
        return;
    }
    if grant {
        begin_grant(false, false);
        return;
        
        
    } else {
        SHELL_CAPS.fetch_and(!CAP_SECRET, Ordering::Relaxed);
        audit::record(audit::REVOKE, 0, CAP_SECRET as u64);
        out(b"SECRET revoked", GREEN);
    }
    out(b"(logged to audit)", GRAY);
}




/// Deliberately make the kernel read user memory WITHOUT a stac/clac window.
/// With SMAP on, the CPU faults and the kernel halts. If SMAP is off, the
/// read succeeds and we say so.
fn smaptest() {
    out(b"kernel reads user memory", RED);
    out(b"with NO stac/clac window", RED);
    out(b"SMAP should HALT the box", GRAY);
    // SAFETY: deliberate. 0x5555_0000_0000 is a mapped user page, so the
    // read is valid unless SMAP stops it, which is what this test shows.
    let v = unsafe { core::ptr::read_volatile(0x5555_0000_0000usize as *const u8) };
    let _ = v;
    out(b"read succeeded: SMAP OFF", RED);
}

/// Bounded guard-page demo. The test stack is much smaller than 4096 frames.
#[inline(never)]
fn recurse(depth: u64) -> u64 {
    if depth == 4096 { return depth; }
    let pad = [depth as u8; 256];
    core::hint::black_box(&pad);
    let r = recurse(depth + 1);
    core::hint::black_box(&pad);
    r.wrapping_add(depth)
}

extern "C" fn overflow_thread() -> ! {
    recurse(0);
    loop {}
}

/// Spawn a kernel thread that overflows its own stack. The guard page
/// should stop it, and the machine halts with a message.
fn overflow() {
    out(b"kernel thread recurses", RED);
    out(b"until its stack ends", RED);
    out(b"guard page should HALT", GRAY);
    crate::scheduler::spawn(overflow_thread, 0);
}












fn end_session(reason: u64) {
    crate::soc::clear();
    crate::shield::clear();
    crate::appwin::logout();
    crate::services::reset_channel();
    *HISTORY.lock()=crate::history::History::new();
    crate::files::shared();
    crate::wan::disable();
    crate::net::configure(false);
    ANALYST.store(false, Ordering::Relaxed);
    SESSION_UNTIL.store(0, Ordering::Relaxed);
    if SHELL_CAPS.fetch_and(!CAP_SECRET, Ordering::Relaxed) & CAP_SECRET != 0 {
        audit::record(audit::REVOKE, 0, CAP_SECRET as u64);
    }
    audit::record(audit::SESSION, 0, reason);
}

pub fn channel_active() -> bool {
    let until = SESSION_UNTIL.load(Ordering::Relaxed);
    until==0 || crate::interrupts::ticks()<until
}

pub fn case_role() -> Option<usize> {
    if !signed_in() {return None;}
    Some(if ANALYST.load(Ordering::Relaxed) {2} else {1})
}

pub fn signed_in() -> bool {
    crate::interrupts::ticks() < SESSION_UNTIL.load(Ordering::Relaxed)
}

pub fn operator_active() -> bool {
    crate::interrupts::ticks() < SESSION_UNTIL.load(Ordering::Relaxed)
        && !ANALYST.load(Ordering::Relaxed)
}

fn session_active() -> bool {
    let expiry = SESSION_UNTIL.load(Ordering::Relaxed);
    if expiry == 0 { return false; }
    if crate::interrupts::ticks() < expiry { return true; }
    end_session(2);
    false
}

/// Login and grant secret: ask for the passphrase, unless locked out.
fn begin_grant(login: bool, analyst: bool) {
    let now = crate::interrupts::ticks();
    if now < LOCKED_UNTIL.load(Ordering::Relaxed) {
        out(b"login/grant locked, wait", RED);
        out(b"(about 30 s after 3 fails)", GRAY);
        return;
    }
    if !crate::input::enter_passphrase() {
        out(b"keyboard busy", RED);
        return;
    }
    ANALYST_PENDING.store(analyst, Ordering::Relaxed);
    LOGIN_PENDING.store(login, Ordering::Relaxed);
    AWAITING.store(true, Ordering::Relaxed);
    out(b"enter passphrase + Enter", CYAN);
    out(b"(masked, empty = cancel)", GRAY);
}

/// Called with the typed passphrase when Enter is pressed in passphrase mode.
fn finish_grant(pass: &[u8]) {
    clear_output();
    let login = LOGIN_PENDING.swap(false, Ordering::Relaxed);
    if pass.is_empty() {
        out(b"cancelled", GRAY);
        return;
    }
    let analyst = ANALYST_PENDING.swap(false, Ordering::Relaxed);
    out(b"checking passphrase...", GRAY);
    let verified = if analyst { auth::verify_analyst(pass) } else { auth::verify(pass) };
    clear_output();
    if verified {
        FAILS.store(0, Ordering::Relaxed);
        if login {
            let expiry = crate::interrupts::ticks().saturating_add(SESSION_TICKS);
            *HISTORY.lock()=crate::history::History::new();
            crate::services::reset_channel();
            SESSION_UNTIL.store(expiry, Ordering::Relaxed);
            ANALYST.store(analyst, Ordering::Relaxed);
            // A role transition cannot inherit a previous SECRET grant.
            if SHELL_CAPS.fetch_and(!CAP_SECRET, Ordering::Relaxed) & CAP_SECRET != 0 {
                audit::record(audit::REVOKE, 0, CAP_SECRET as u64);
            }
            audit::record(audit::SESSION, 0, if analyst { 6 } else { 1 });
            if analyst { out(b"analyst: 5 minute session", GREEN); }
            else { out(b"operator: 5 minute session", GREEN); }
            return;
        }
        SHELL_CAPS.fetch_or(CAP_SECRET, Ordering::Relaxed);
        audit::record(audit::GRANT, 0, CAP_SECRET as u64);
        out(b"SECRET granted", GREEN);
        out(b"(logged to audit)", GRAY);
    } else {
        let n = FAILS.fetch_add(1, Ordering::Relaxed) + 1;
        audit::record(audit::AUTH_FAIL, 0, n as u64);
        out(b"wrong passphrase", RED);
        if n >= 3 {
            FAILS.store(0, Ordering::Relaxed);
            LOCKED_UNTIL.store(crate::interrupts::ticks() + LOCKOUT_TICKS, Ordering::Relaxed);
            out(b"3 fails: auth locked", RED);
            out(b"for about 30 seconds", GRAY);
        } else {
            out(b"(logged to audit)", GRAY);
        }
    }
}



pub(crate) fn run_program(arg: &[u8]) {
    if arg == b"review" && !session_active() {
        audit::record(audit::SESSION, 0, 3);
        out(b"login needed for review", RED);
        return;
    }
    if arg.is_empty() {
        out(b"usage: run <program>", GRAY);
        out(b"hello badwrite helloelf", GRAY);
        out(b"data rotest nxtest exittest", GRAY);
        out(b"apps lists all programs", GRAY);
        return;
    }
    let p = match crate::programs::find(arg) {
        Some(p) => p,
        None => {
            if operator_active() {
                match crate::dpm::Name::parse(arg).and_then(|n|crate::dpm::act(b"run",n)) {
                    Ok(_)=>{},
                    Err(e)=>out(e,RED),
                }
            } else {out(b"no such program", RED);}
            return;
        }
    };
    if let Err(why) = crate::scheduler::admission() {
        out(b"cannot start program:", RED);
        out(why, GRAY);
        return;
    }
    // Publish keyboard focus before a new thread can issue its first read.
    let started = x86_64::instructions::interrupts::without_interrupts(|| {
        if !crate::programs::run(p) { return false; }
        if p.caps & (crate::syscall::CAP_SEND|crate::syscall::CAP_RECEIVE)!=0 {
            crate::services::bind_channel(crate::scheduler::last_thread_id());
        }
        out(b"started in ring 3", CYAN);
        if p.caps & crate::syscall::CAP_INPUT != 0 {
            crate::input::set_foreground(crate::scheduler::last_thread_id());
        }
        true
    });
    if !started {
        out(b"could not start program", RED);
    }
}

/// Output from a user program (SYS_WRITE). The prefix is chosen by the
/// kernel, not by the program, and only printable ASCII is kept.
pub fn program_out(tid: usize, msg: &[u8]) {
    let mut line = [b' '; OUT_WIDTH];
    line[0] = b't';
    let mut i = 1;
    if tid >= 100 {
        line[i] = b'0' + (tid / 100 % 10) as u8;
        i += 1;
    }
    if tid >= 10 {
        line[i] = b'0' + (tid / 10 % 10) as u8;
        i += 1;
    }
    line[i] = b'0' + (tid % 10) as u8;
    i += 1;
    line[i] = b':';
    i += 2;
    for &b in msg {
        if i >= OUT_WIDTH {
            break;
        }
        line[i] = if (0x20..0x7f).contains(&b) { b } else { b'.' };
        i += 1;
    }
    // Scroll only program output, retaining the newest four rows.
    if OUT_ROW.load(Ordering::Relaxed) > OUT_LAST {
        for r in OUT_FIRST..OUT_LAST {
            for c in OUT_COL..OUT_COL + OUT_WIDTH {
                if crate::video::active() {
                    let [ch, fg] = crate::video::cell((r+1)*80 + c);
                    crate::video::put(r*80 + c, ch, fg);
                    continue;
                }
                // SAFETY: both cells lie inside the VGA text window.
                unsafe {
                    let dst = crate::VGA.add((r * 80 + c) * 2);
                    let src = dst.add(160);
                    core::ptr::write_volatile(dst, core::ptr::read_volatile(src));
                    core::ptr::write_volatile(dst.add(1), core::ptr::read_volatile(src.add(1)));
                }
            }
        }
        OUT_ROW.store(OUT_LAST, Ordering::Relaxed);
    }
    out(&line, CYAN);
}



/// Report why a program could not be started.
pub fn note_error(msg: &[u8]) {
    out(b"program rejected:", RED);
    out(msg, RED);
}



/// Redraw the shell's own input line (used when the keyboard returns to it).
pub fn redraw_input() {
    let g = INPUT.lock();
    draw_input(&g.0, g.1);
}






/// A line made of a label and a number, for the `mem` command.
pub(crate) fn label_num(label: &[u8], n: u64) -> [u8; OUT_WIDTH] {
    let mut line = [b' '; OUT_WIDTH];
    let mut i = 0usize;
    for &b in label {
        if i < OUT_WIDTH {
            line[i] = b;
            i += 1;
        }
    }
    let mut digits = [0u8; 20];
    let mut d = digits.len();
    let mut v = n;
    if v == 0 {
        d -= 1;
        digits[d] = b'0';
    }
    while v > 0 {
        d -= 1;
        digits[d] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    for &b in &digits[d..] {
        if i < OUT_WIDTH {
            line[i] = b;
            i += 1;
        }
    }
    line
}

/// `mem`: where the memory stands. Used to check that nothing leaks.
fn mem_command() {
    out(&label_num(b"frames free: ", crate::memory::frames_free() as u64), WHITE);
    out(&label_num(b"frames freed: ", crate::memory::frames_freed_total()), WHITE);
    out(&label_num(b"frees refused: ", crate::memory::frees_refused()), WHITE);
    out(&label_num(b"heap free: ", crate::allocator::heap_free() as u64), WHITE);
}


/// `mem2`: teardown and loader statistics.
fn mem2_command() {
    out(&label_num(b"spaces freed: ", crate::memory::spaces_destroyed()), WHITE);
    out(&label_num(b"teardown anomalies: ", crate::memory::teardown_anomalies()), WHITE);
    out(&label_num(b"frames lost: ", crate::loader::lost() as u64), WHITE);
    out(&label_num(b"reap failures: ", crate::scheduler::reap_failures()), WHITE);
}


/// Each row shows a thread number, program name and decimal capability mask.
fn ps_command(arg: &[u8]) {
    let mut first = 0usize;
    for &b in arg {
        if !b.is_ascii_digit() || first * 10 + (b - b'0') as usize >= 250 {
            out(b"usage: ps [0..249]", GRAY);
            return;
        }
        first = first * 10 + (b - b'0') as usize;
    }
    let page = crate::scheduler::process_page(first);
    if page[0].is_none() {
        out(b"no live user processes", GRAY);
        return;
    }
    for &(tid, index, caps) in page[..3].iter().flatten() {
        let name: &[u8] = match crate::programs::PROGRAMS.get(index as usize) {
            Some(p) => p.name,
            None if index==crate::dpm::PROCESS => b"disk app",
            None => b"boot",
        };
        let mut line = label_num(b"t", tid as u64);
        let n = name.len().min(10);
        line[5..5 + n].copy_from_slice(&name[..n]);
        line[16..].copy_from_slice(&label_num(b"c", caps as u64)[..11]);
        out(&line, WHITE);
    }
    if let Some((next, _, _)) = page[3] {
        out(&label_num(b"next: ps ", next as u64), CYAN);
    }
}

/// `kill <n>`: end one user program from the console.
fn kill_command(arg: &[u8]) {
    let mut n: usize = 0;
    let mut ok = !arg.is_empty();
    for &b in arg {
        if b.is_ascii_digit() && n < 1000 {
            n = n * 10 + (b - b'0') as usize;
        } else {
            ok = false;
            break;
        }
    }
    if !ok {
        out(b"usage: kill <thread>", GRAY);
        return;
    }
    if crate::scheduler::kill_thread(n) {
        audit::record(audit::KILL, n as u8, 18);
        crate::input::release(n);
        out(&label_num(b"ended thread ", n as u64), WHITE);
        out(b"(memory is reclaimed soon)", GRAY);
    } else {
        out(b"cannot end that thread", RED);
        out(b"(kernel, dead or unknown)", GRAY);
    }
}

/// `threads`: how many threads exist, how many are alive, how many were reaped.
fn threads_command() {
    let (total, live) = crate::scheduler::thread_stats();
    out(&label_num(b"threads started: ", total as u64), WHITE);
    out(&label_num(b"threads alive: ", live as u64), WHITE);
    out(&label_num(b"reaped: ", crate::scheduler::reaped_total()), WHITE);
    out(&label_num(b"stack pool: ", crate::scheduler::pool_len() as u64), WHITE);
}

/// `stress <program> <n>`: start a program n times, one at a time, waiting for
/// each to end and be reaped. A leak test: use it with programs that end
/// themselves (exittest) or are killed (rotest).
fn stress_command(arg: &[u8]) {
    let mut sp = arg.len();
    for (i, &b) in arg.iter().enumerate() {
        if b == b' ' {
            sp = i;
            break;
        }
    }
    if sp == arg.len() {
        out(b"usage: stress <prog> <n>", GRAY);
        return;
    }
    let name = &arg[..sp];
    if !matches!(name, b"exittest" | b"rotest" | b"nxtest") {
        out(b"exittest rotest nxtest only", RED);
        return;
    }
    let mut count: u32 = 0;
    for &b in &arg[sp + 1..] {
        if b.is_ascii_digit() && count < 1000 {
            count = count * 10 + (b - b'0') as u32;
        } else if b != b' ' {
            out(b"usage: stress <prog> <n>", GRAY);
            return;
        }
    }
    if count == 0 || count > 200 {
        out(b"n must be 1 to 200", GRAY);
        return;
    }
    let p = match crate::programs::find(name) {
        Some(p) => p,
        None => {
            out(b"no such program", RED);
            return;
        }
    };

    let mut done = 0u32;
    while done < count {
        if let Err(why) = crate::scheduler::admission() {
            clear_output();
            out(why, RED);
            break;
        }
        if !crate::programs::run(p) {
            clear_output();
            out(b"start failed", RED);
            break;
        }
        let tid = crate::scheduler::last_thread_id();
        // Wait (about 80 seconds at most) for it to end and be reaped.
        let mut waited = 0u32;
        loop {
            crate::scheduler::reap_pending();
            if crate::scheduler::is_reaped(tid) {
                break;
            }
            if waited > 1500 {
                clear_output();
                out(b"stuck: never reaped", RED);
                out(&label_num(b"thread ", tid as u64), WHITE);
                return;
            }
            x86_64::instructions::hlt();
            waited += 1;
        }
        done += 1;
    }
    clear_output();
    out(&label_num(b"stress cycles done: ", done as u64), WHITE);
}






/// One start-and-reap cycle: start the program, then wait (about 80 seconds at
/// most) for it to end and for its memory to be completely returned.
fn run_cycle(p: &crate::programs::Program) -> Result<(), &'static [u8]> {
    if let Err(why) = crate::scheduler::admission() {
        return Err(why);
    }
    if !crate::programs::run(p) {
        return Err(b"start failed");
    }
    let tid = crate::scheduler::last_thread_id();
    let mut waited = 0u32;
    loop {
        crate::scheduler::reap_pending();
        if crate::scheduler::is_reaped(tid) {
            return Ok(());
        }
        if waited > 1500 {
            return Err(b"never reaped");
        }
        x86_64::instructions::hlt();
        waited += 1;
    }
}

/// `leaktest`: an automatic leak test with a pass or fail verdict. It starts
/// exittest and rotest 40 times in total and requires that physical frames,
/// pooled kernel stacks and live threads come back EXACTLY. Heap use may drift
/// by what the growing thread table explains (one small entry per thread ever
/// started); a leaked kernel stack would be 28 KB, far above that.
fn leaktest_command() {
    clear_output();
    if crate::interrupts::ticks() < 2700 {
        out(b"wait: boot still settling", RED);
        out(b"(try after tick 2700)", GRAY);
        return;
    }
    let ex = match crate::programs::find(b"exittest") {
        Some(p) => p,
        None => {
            out(b"exittest missing", RED);
            return;
        }
    };
    let ro = match crate::programs::find(b"rotest") {
        Some(p) => p,
        None => {
            out(b"rotest missing", RED);
            return;
        }
    };

    // Settle, then take one warm-up cycle so a new kernel stack (if the pool
    // was empty) is already in the pool before the baseline is taken.
    crate::scheduler::reap_pending();
    if let Err(why) = run_cycle(ex) {
        clear_output();
        out(b"warm-up failed:", RED);
        out(why, RED);
        return;
    }

    let f0 = crate::memory::frames_free();
    let h0 = crate::allocator::heap_free();
    let pool0 = crate::scheduler::pool_len();
    let (_, alive0) = crate::scheduler::thread_stats();
    let reaped0 = crate::scheduler::reaped_total();

    const CYCLES: u64 = 40;
    let mut cycle_error: Option<&'static [u8]> = None;
    for i in 0..CYCLES {
        let p = if i % 2 == 0 { ex } else { ro };
        if let Err(why) = run_cycle(p) {
            cycle_error = Some(why);
            break;
        }
    }
    crate::scheduler::reap_pending();

    let f1 = crate::memory::frames_free();
    let h1 = crate::allocator::heap_free();
    let pool1 = crate::scheduler::pool_len();
    let (_, alive1) = crate::scheduler::thread_stats();
    let reaped1 = crate::scheduler::reaped_total();

    let allowed = 16384usize + 64 * (CYCLES as usize);
    let drift = h0.saturating_sub(h1);

    let mut reason: &[u8] = b"";
    if let Some(why) = cycle_error {
        reason = why;
    } else if f1 != f0 {
        reason = b"frames";
    } else if pool1 != pool0 {
        reason = b"stack pool";
    } else if alive1 != alive0 {
        reason = b"alive count";
    } else if reaped1 - reaped0 != CYCLES {
        reason = b"reap count";
    } else if drift > allowed {
        reason = b"heap";
    } else if crate::memory::teardown_anomalies() != 0 {
        reason = b"anomalies";
    } else if crate::loader::lost() != 0 {
        reason = b"frames lost";
    } else if crate::scheduler::reap_failures() != 0 {
        reason = b"reap errors";
    } else if !crate::memory::shared_frame_intact() {
        reason = b"shared frame";
    }

    clear_output();
    if reason.is_empty() {
        out(b"LEAK TEST PASS (40 cycles)", GREEN);
    } else {
        out(b"LEAK TEST FAIL", RED);
    }
    out(&label_num(b"frames drift: ", f1.abs_diff(f0) as u64), WHITE);
    out(&label_num(b"heap drift bytes: ", drift as u64), WHITE);
    if reason.is_empty() {
        out(b"pool, threads: exact", GRAY);
    } else {
        let prefix = b"fail: ";
        let mut line = [b' '; OUT_WIDTH];
        line[..prefix.len()].copy_from_slice(prefix);
        let k = core::cmp::min(reason.len(), OUT_WIDTH - prefix.len());
        line[prefix.len()..prefix.len() + k].copy_from_slice(&reason[..k]);
        out(&line, RED);
    }
}



fn network(arg: &[u8], operator: bool) {
    match arg {
        b"allow" | b"deny" if operator => {
            crate::net::configure(arg == b"allow");
            audit::record(audit::SESSION, 0, if arg == b"allow" { 4 } else { 5 });
        }
        b"allow" | b"deny" => {
            audit::record(audit::SESSION, 0, 3);
            out(b"operator only: login", RED);
            return;
        }
        b"" => {}
        _ => {
            let mut reply = [0u8; 64];
            match crate::net::echo(arg, &mut reply) {
                Some(n) => {
                    out(b"127.0.0.1 UDP 7000", CYAN);
                    for chunk in reply[..n].chunks(OUT_WIDTH) { out(chunk, WHITE); }
                }
                None => out(b"loopback packet dropped", RED),
            }
            return;
        }
    }
    let (open, accepted, dropped) = crate::net::stats();
    if open { out(b"UDP echo: allowed", GREEN); }
    else { out(b"UDP echo: denied", GRAY); }
    out(&label_num(b"accepted: ", accepted), WHITE);
    out(&label_num(b"dropped: ", dropped), WHITE);
}

/// Six named virtual files share storage with the ring-3 notes application.
fn note_file(cmd: &[u8], arg: &[u8]) {
    let mut parts = arg.splitn(2, |&b| b == b' ');
    let name = parts.next().unwrap_or_default();
    let data = parts.next();
    let [b'n', b'o', b't', b'e', id @ b'1'..=b'6'] = name else {
        out(b"use note1 to note6", GRAY);
        return;
    };
    let mut packet = [0u8; 64];
    packet[0] = *id;
    match (cmd, data) {
        (b"cat", None) => {
            if let Some(n) = crate::services::read(&mut packet) {
                if n == 0 { out(b"(empty)", GRAY); }
                for row in packet[..n].chunks(OUT_WIDTH) { out(row, WHITE); }
                audit::record(audit::SERVICE, 0, 9);
            }
        }
        (b"put", Some([])) => out(b"use put note1 text", GRAY),
        (b"put", Some(_)) | (b"rm", None) => {
            let text = data.unwrap_or_default();
            if text.len() > 63 { out(b"text too long", RED); return; }
            packet[1..1 + text.len()].copy_from_slice(text);
            let ok = x86_64::instructions::interrupts::without_interrupts(|| {
                crate::services::write(&packet[..1 + text.len()]).is_some()
            });
            if ok {
                audit::record(audit::SERVICE, 0, 10);
                out(b"updated", GREEN);
            } else { out(b"write failed", RED); }
        }
        _ => out(b"put note1 text | rm note1", GRAY),
    }
}
