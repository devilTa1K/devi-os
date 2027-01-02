use crate::{put_char, put_num, put_str, CYAN, GRAY, RED, WHITE};
use sha2::{Digest, Sha256};
use spin::Mutex;
use x86_64::instructions::interrupts;

const GREEN: u8 = 0x0A;

// Event kinds.
pub const BOOT: u8 = 1;
pub const START: u8 = 2;
pub const DENY: u8 = 3;
pub const KILL: u8 = 4;
pub const GRANT: u8 = 5;
pub const REVOKE: u8 = 6;
pub const SANDBOX: u8 = 7;
pub const AUTH_FAIL: u8 = 8;
pub const READ: u8 = 9;
pub const BADPTR: u8 = 10;
pub const EXIT: u8 = 11;
pub const FOCUS: u8 = 12;
pub const REAP: u8 = 13;
pub const LINK: u8 = 21;
pub const VOLUME: u8 = 20;
pub const SESSION: u8 = 19;
pub const SERVICE: u8 = 18;
const IMAGE_FIRST: u8 = 14;
const IMAGE_LAST: u8 = 17;

/// Hash the whole embedded file before taking the scheduler lock.
pub fn image_digest(image: &[u8]) -> [u8; 32] {
    Sha256::digest(image).into()
}

/// Called before the new thread can run. Retain the DT1 wire format and
/// START capability field. Four consecutive u64 arguments carry all 256 bits.
pub fn record_launch(tid: u8, caps: u32, digest: &[u8; 32]) {
    interrupts::without_interrupts(|| {
        record(START, tid, caps as u64);
        for (i, bytes) in digest.chunks_exact(8).enumerate() {
            let mut word = [0u8; 8];
            word.copy_from_slice(bytes);
            record(IMAGE_FIRST + i as u8, tid, u64::from_be_bytes(word));
        }
    });
}

/// The log keeps the newest CAP entries (a ring). The hash chain still
/// links every entry to the one before it.
const CAP: usize = 64;

#[derive(Clone, Copy)]
struct Entry {
    seq: u64,
    tick: u64,
    kind: u8,
    thread: u8,
    arg: u64,
    prev: [u8; 32],
    hash: [u8; 32],
}

const EMPTY: Entry = Entry {
    seq: 0,
    tick: 0,
    kind: 0,
    thread: 0,
    arg: 0,
    prev: [0; 32],
    hash: [0; 32],
};

struct Log {
    board: crate::detection::Board,
    entries: [Entry; CAP],
    /// Total entries ever appended.
    count: u64,
    /// Hash of the newest entry (the chain head).
    head: [u8; 32],
    /// Demo only: (seq, original arg) of the entry the `tamper` command changed.
    backup: Option<(u64, u64)>,
}

static LOG: Mutex<Log> = Mutex::new(Log {
    board: crate::detection::Board::new(),
    entries: [EMPTY; CAP],
    count: 0,
    head: [0; 32],
    backup: None,
});

/// Denial counters per (thread, syscall) so a flood cannot fill the log.
static DENY_COUNTS: Mutex<[[u32; 16]; 256]> = Mutex::new([[0; 16]; 256]);

/// hash = SHA-256(prev_hash || seq || tick || kind || thread || arg)
fn compute(prev: &[u8; 32], seq: u64, tick: u64, kind: u8, thread: u8, arg: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev);
    h.update(seq.to_le_bytes());
    h.update(tick.to_le_bytes());
    h.update([kind, thread]);
    h.update(arg.to_le_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

/// Append one entry. Only kernel code can call this; apps cannot.
pub fn record(kind: u8, thread: u8, arg: u64) {
    interrupts::without_interrupts(|| {
        let mut log = LOG.lock();
        let seq = log.count;
        let prev = log.head;
        let tick = crate::interrupts::ticks();
        let hash = compute(&prev, seq, tick, kind, thread, arg);
        log.entries[(seq % CAP as u64) as usize] = Entry { seq, tick, kind, thread, arg, prev, hash };
        log.head = hash;
        log.count = seq + 1;
        let rule=match (kind,arg) {
            (AUTH_FAIL,_)=>Some(0),
            (DENY,_)|(SESSION,3)=>Some(1),
            (LINK,5)=>Some(2),
            (BADPTR,_)=>Some(3),
            (KILL,13..=17)=>Some(4),
            _=>None,
        };
        if kind==VOLUME {log.board.observe(0,seq,tick);}
        if kind==LINK && (2..=6).contains(&arg){log.board.observe(1,seq,tick);}
        if let Some(rule)=rule {log.board.event(rule,seq,thread,tick);}
        crate::serial::emit_line(b"DT1", seq, tick, kind, thread, arg, &prev, &hash);
    });
}

/// Log a denied syscall, but only the first one per (thread, call) and then
/// every 512th, so a flood of denials cannot push real evidence out.
pub fn record_denial(thread: usize, call: u64) {
    if call == 0 || call >= 16 {
        return;
    }
    let t = if thread > 255 { 255 } else { thread };
    let n = interrupts::without_interrupts(|| {
        let mut counts = DENY_COUNTS.lock();
        let slot = &mut counts[t][call as usize];
        *slot = slot.wrapping_add(1);
        *slot
    });
    if n == 1 || n % 512 == 0 {
        record(DENY, thread as u8, call);
    }
}

/// Walk the retained entries and recompute every hash. Returns
/// (true, entries_checked) or (false, first_bad_seq).
fn verify_locked(log: &Log) -> (bool, u64) {
    let n = if log.count < CAP as u64 { log.count } else { CAP as u64 };
    if n == 0 {
        return (true, 0);
    }
    let first = log.count - n;
    let mut expected = log.entries[(first % CAP as u64) as usize].prev;
    let mut s = first;
    while s < log.count {
        let e = &log.entries[(s % CAP as u64) as usize];
        if e.seq != s
            || e.prev != expected
            || compute(&e.prev, e.seq, e.tick, e.kind, e.thread, e.arg) != e.hash
        {
            return (false, s);
        }
        expected = e.hash;
        s += 1;
    }
    if expected != log.head {
        return (false, log.count - 1);
    }
    (true, n)
}

fn kind_name(k: u8) -> &'static [u8; 5] {
    match k {
        BOOT => b"BOOT ",
        START => b"START",
        DENY => b"DENY ",
        KILL => b"KILL ",
        GRANT => b"GRANT",
        REVOKE => b"REVOK",
        SANDBOX => b"SANDB",
        AUTH_FAIL => b"AUTHF",
        READ => b"READ ",
        BADPTR => b"BADPT",
        EXIT => b"EXIT ",
        FOCUS => b"FOCUS",
        LINK => b"NET  ",
        VOLUME => b"FILES",
        SESSION => b"LOGIN",
        SERVICE => b"APP  ",
        REAP => b"REAP ",
        IMAGE_FIRST..=IMAGE_LAST => b"IMAGE",
        _ => b"???? ",
    }
}

fn arg_name(kind: u8, arg: u64) -> &'static [u8; 8] {
    match (kind, arg) {
        (LINK, 0) => b"OFF     ",
        (LINK, 1) => b"ON      ",
        (LINK, 2) => b"UDP     ",
        (LINK, 3) => b"WEB     ",
        (LINK, 4) => b"DNS     ",
        (LINK, 6) => b"DHCP    ",
        (LINK, _) => b"FAILED  ",
        (VOLUME, _) => b"COMMIT  ",
        (DENY, 1) => b"PRINT   ",
        (DENY, 2) => b"NETWORK ",
        (DENY, 3) => b"FILES   ",
        (DENY, 5) => b"AUDITLOG",
        (DENY, 6) => b"WRITE   ",
        (DENY, 8) => b"INPUT   ",
        (KILL, 14) => b"PGFAULT ",
        (KILL, 13) => b"GPFAULT ",
        (KILL, 15) => b"NXFAULT ",
        (KILL, 16) => b"WRFAULT ",
        (KILL, 17) => b"FLTRKILL",
        (KILL, 18) => b"CONSOLE ",
        (SANDBOX, _) => b"FILTER  ",
        (AUTH_FAIL, _) => b"BAD PASS",
        (READ, _) => b"SECRET  ",
        (BADPTR, _) => b"BAD PTR ",
        (EXIT, _) => b"NORMAL  ",
        (FOCUS, 1) => b"TAKE    ",
        (FOCUS, 2) => b"LINE    ",
        (FOCUS, 3) => b"ESC-TAKE",
        (FOCUS, 4) => b"ESC-FG  ",
        (FOCUS, 5) => b"PASS-ON ",
        (FOCUS, 6) => b"PASS-OFF",
        (IMAGE_FIRST..=IMAGE_LAST, _) => b"SHA-256 ",
        (SESSION, 7) => b"STANDARD",
        (SESSION, 8) => b"STRICT  ",
        (SESSION, 10) => b"WAN LOCK",
        (SESSION, 11) => b"UNLOCK  ",
        (SESSION, 12) => b"RECOVER ",
        (SESSION, 9) => b"READALL ",
        (SESSION, 101..=108) => b"HOLD    ",
        (SESSION, 201..=208) => b"RESTORE ",
        (SESSION, 0) => b"LOGOUT  ",
        (SESSION, 1) => b"OPERATOR",
        (SESSION, 2) => b"EXPIRED ",
        (SESSION, 4) => b"ALLOW   ",
        (SESSION, 5) => b"DENY    ",
        (SESSION, 6) => b"ANALYST ",
        (SESSION, 3) => b"REFUSED ",
        (SERVICE, 9) => b"NOTEREAD",
        (SERVICE, 10) => b"NOTESAVE",
        (SERVICE, 11) => b"SEND    ",
        (SERVICE, 13) => b"OPEN    ",
        (SERVICE, 14) => b"READFILE",
        (SERVICE, 12) => b"RECEIVE ",
        (REAP, _) => b"FREED   ",
        (START, _) => b"RING 3  ",
        (BOOT, _) => b"        ",
        (GRANT, _) => b"SECRET  ",
        (REVOKE, _) => b"SECRET  ",
        _ => b"?       ",
    }
}

fn put_seq(row: usize, col: usize, seq: u64, color: u8) {
    let s = seq % 1000;
    put_char(row, col, b'#', color);
    put_char(row, col + 1, b'0' + (s / 100 % 10) as u8, color);
    put_char(row, col + 2, b'0' + (s / 10 % 10) as u8, color);
    put_char(row, col + 3, b'0' + (s % 10) as u8, color);
}

fn entry_line(e: &Entry) -> [u8; 22] {
    let mut buf = [b' '; 22];
    let s = e.seq % 1000;
    buf[0] = b'#';
    buf[1] = b'0' + (s / 100 % 10) as u8;
    buf[2] = b'0' + (s / 10 % 10) as u8;
    buf[3] = b'0' + (s % 10) as u8;
    buf[5..10].copy_from_slice(kind_name(e.kind));
    buf[10] = b't';
    buf[11] = b'0' + e.thread / 100;
    buf[12] = b'0' + (e.thread / 10) % 10;
    buf[13] = b'0' + e.thread % 10;
    buf[14..22].copy_from_slice(arg_name(e.kind, e.arg));
    buf
}

fn draw_entry(row: usize, e: &Entry) {
    let buf = entry_line(e);
    let color = if e.kind == DENY || e.kind == KILL || e.kind == AUTH_FAIL || e.kind == BADPTR { RED } else { GRAY };
    put_str(row, 2, &buf, color);
}

// The existing half-second monitor verifies the chain. Do not hash the
// entire ring again on each pointer movement or window repaint.
static CHAIN: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
pub fn chain_sample() -> u8 { CHAIN.load(core::sync::atomic::Ordering::Relaxed) }

// Return a consistent retained event and chain verdict from the same lock.
#[derive(Clone,Copy)]
pub struct Hit {pub seq:u64,pub tick:u64,pub tid:u8,pub line:[u8;22],pub alert:bool}
pub struct Search {
    pub total:usize,pub threads:usize,pub alerts:usize,pub hits:[Option<Hit>;7],
}
pub fn search(q:crate::filters::Query)->Search {
    interrupts::without_interrupts(||{
        let log=LOG.lock();
        let mut seen=[false;256];
        let mut result=Search{total:0,threads:0,alerts:0,hits:[None;7]};
        for n in 0..log.count.min(CAP as u64) {
            let e=&log.entries[((log.count-1-n)%CAP as u64) as usize];
            if !q.accepts(e.kind,e.arg,e.thread,e.tick){continue;}
            let alert=crate::filters::matches(1,e.kind,e.arg);
            if alert {result.alerts+=1;}
            if !seen[e.thread as usize] {seen[e.thread as usize]=true;result.threads+=1;}
            if (q.skip..q.skip+7).contains(&result.total) {
                result.hits[result.total-q.skip]=Some(Hit{seq:e.seq,tick:e.tick,
                    tid:e.thread,line:entry_line(e),alert});
            }
            result.total+=1;
        }
        result
    })
}

pub fn timeline(back:usize)->Option<(u64,u64,[u8;22],bool)> {
    interrupts::without_interrupts(|| {
        let log=LOG.lock();
        if back>=CAP || back as u64>=log.count {return None;}
        let seq=log.count-1-back as u64;
        let e=&log.entries[(seq%CAP as u64) as usize];
        Some((seq,e.tick,entry_line(e),verify_locked(&log).0))
    })
}

pub fn board<T>(action:impl FnOnce(&mut crate::detection::Board)->T)->T {
    interrupts::without_interrupts(||action(&mut LOG.lock().board))
}

pub fn pending_review()->bool {
    crate::shell::case_role().is_some_and(|role|board(|b|b.rows.iter().any(|r|r.stamp>b.seen[role-1])))
}

pub fn incidents()->([crate::detection::Incident;crate::detection::LIMIT],u64) {
    interrupts::without_interrupts(||{
        let log=LOG.lock();
        (log.board.rows,log.board.dropped)
    })
}

pub fn incident_action(id:u64,state:usize)->Option<u64> {
    interrupts::without_interrupts(||{
        let role=crate::shell::case_role()?;
        let mut log=LOG.lock();
        let tick=crate::interrupts::ticks();
        if id==0 && state==0 {
            let seq=log.count.saturating_sub(1);
            let created=log.board.event(6,seq,0,tick);
            log.board.rows[0].owner=role;
            return Some(created);
        }
        log.board.transition(id,state,role,tick).then_some(id)
    })
}

pub fn activity()->[Option<(u64,[u8;22])>;6] {
    interrupts::without_interrupts(||{
        let log=LOG.lock();
        let mut items=[None;6];
        let mut n=0;
        for i in 0..log.count.min(CAP as u64) {
            let e=&log.entries[((log.count-1-i)%CAP as u64) as usize];
            if matches!(e.kind,START|EXIT|KILL|REAP) {
                items[n]=Some((e.tick,entry_line(e)));
                n+=1;
                if n==items.len(){break;}
            }
        }
        items
    })
}

pub fn verify_now() -> (bool,u64) {
    interrupts::without_interrupts(|| {
        let mut log=LOG.lock();
        let verdict=verify_locked(&log);
        log.board.chain(verdict.0,verdict.1,crate::interrupts::ticks());
        verdict
    })
}

pub struct Review {
    pub retained: usize,
    pub denied: usize,
    pub auth: usize,
    pub kills: usize,
    pub pointers: usize,
    pub failed_net: usize,
    pub recent: [Option<[u8;22]>;4],
}

pub fn review() -> Review {
    interrupts::without_interrupts(|| {
        let log = LOG.lock();
        let mut r = Review { retained: log.count.min(CAP as u64) as usize,
            denied:0, auth:0, kills:0, pointers:0, failed_net:0, recent:[None;4] };
        let mut shown=0;
        for i in 0..r.retained {
            let e=&log.entries[((log.count-1-i as u64)%CAP as u64) as usize];
            match (e.kind,e.arg) {
                (DENY,_) | (SESSION,3) => r.denied+=1,
                (AUTH_FAIL,_) => r.auth+=1,
                (KILL,_) => r.kills+=1,
                (BADPTR,_) => r.pointers+=1,
                (LINK,5) => r.failed_net+=1,
                _ => continue,
            }
            if shown<4 { r.recent[shown]=Some(entry_line(e)); shown+=1; }
        }
        r
    })
}

pub fn draw_panel() {
    interrupts::without_interrupts(|| {
        let mut log = LOG.lock();
        let (ok, bad) = verify_locked(&log);
        log.board.chain(ok,bad,crate::interrupts::ticks());
        CHAIN.store(if ok {1} else {2},core::sync::atomic::Ordering::Relaxed);

        put_str(14, 2, b"-- AUDIT LOG --", CYAN);
        put_str(15, 2, b"Entries:", GRAY);
        put_num(15, 11, log.count, WHITE);

        if ok {
            put_str(16, 2, b"Chain: VERIFIED      ", GREEN);
        } else {
            put_str(16, 2, b"Chain: BROKEN at ", RED);
            put_seq(16, 19, bad, RED);
        }

        const HEX: &[u8; 16] = b"0123456789abcdef";
        put_str(17, 2, b"Head: ", GRAY);
        for i in 0..4 {
            let b = log.head[i];
            put_char(17, 8 + i * 2, HEX[(b >> 4) as usize], WHITE);
            put_char(17, 9 + i * 2, HEX[(b & 0xF) as usize], WHITE);
        }

        // The three newest entries, oldest of the three first.
        let shown = if log.count < 3 { log.count } else { 3 };
        for i in 0..shown {
            let seq = log.count - shown + i;
            let e = &log.entries[(seq % CAP as u64) as usize];
            draw_entry(18 + i as usize, e);
        }
    });
}

pub fn init() {
    put_str(2, 2, b"DevilTalk audit monitor", GRAY);
    record(BOOT, 0, 0);
    draw_panel();
}

/// A kernel thread that re-verifies the chain and redraws the panel.
pub extern "C" fn monitor() -> ! {
    let mut last = 0;
    loop {
        crate::scheduler::reap_pending();
        let now = crate::interrupts::ticks();
        if now.wrapping_sub(last) >= 9 {
            last = now;
            draw_panel();
        }
        // No lock is held. Sleep until the next interrupt instead of spinning.
        crate::interrupts::sleep_until_irq();
    }
}

/// Demo: simulate an attacker editing the newest log entry in place.
pub fn tamper() {
    interrupts::without_interrupts(|| {
        let mut log = LOG.lock();
        if log.count == 0 || log.backup.is_some() {
            return;
        }
        let seq = log.count - 1;
        let idx = (seq % CAP as u64) as usize;
        let orig = log.entries[idx].arg;
        log.backup = Some((seq, orig));
        log.entries[idx].arg = orig ^ 1;
    });
}

/// Demo: undo the forged edit.
pub fn repair() {
    interrupts::without_interrupts(|| {
        let mut log = LOG.lock();
        if let Some((seq, orig)) = log.backup {
            let idx = (seq % CAP as u64) as usize;
            if log.entries[idx].seq == seq {
                log.entries[idx].arg = orig;
            }
            log.backup = None;
        }
    });
}

/// Format the n-th newest retained entry (0 = newest) as a 22-character
/// line. Returns the text and whether it is a security event (DENY or KILL).
pub fn newest_line(n: usize) -> Option<([u8; 22], bool)> {
    interrupts::without_interrupts(|| {
        let log = LOG.lock();
        if n >= CAP || (n as u64) >= log.count {
            return None;
        }
        let seq = log.count - 1 - n as u64;
        let e = &log.entries[(seq % CAP as u64) as usize];
        let buf = entry_line(e);
        Some((buf, e.kind == DENY || e.kind == KILL || e.kind == AUTH_FAIL || e.kind == BADPTR))
    })
}















/// Re-send every retained entry to the serial port, tagged as a re-export.
/// The host compares these with what it received live. Returns the count.
pub fn export_all() -> u64 {
    interrupts::without_interrupts(|| {
        let log = LOG.lock();
        let n = if log.count < CAP as u64 { log.count } else { CAP as u64 };
        let mut s = log.count - n;
        while s < log.count {
            let e = &log.entries[(s % CAP as u64) as usize];
            crate::serial::emit_line(b"DT1R", e.seq, e.tick, e.kind, e.thread, e.arg, &e.prev, &e.hash);
            s += 1;
        }
        n
    })
}

/// Demo of the attack an in-kernel check cannot see: edit an entry AND
/// recompute every hash after it, so the chain still verifies. Irreversible
/// until reboot. Only the host-side anchor catches it.
pub fn forge() {
    interrupts::without_interrupts(|| {
        let mut log = LOG.lock();
        if log.count < 4 || log.backup.is_some() {
            return;
        }
        let target = log.count - 3;
        let n = if log.count < CAP as u64 { log.count } else { CAP as u64 };
        if target < log.count - n {
            return;
        }
        let mut prev = log.entries[(target % CAP as u64) as usize].prev;
        let mut s = target;
        while s < log.count {
            let idx = (s % CAP as u64) as usize;
            let mut e = log.entries[idx];
            if s == target {
                e.arg ^= 1;
            }
            e.prev = prev;
            e.hash = compute(&e.prev, e.seq, e.tick, e.kind, e.thread, e.arg);
            prev = e.hash;
            log.entries[idx] = e;
            s += 1;
        }
        log.head = prev;
    });
}





/// Size in bytes of one record handed to ring 3:
/// seq u32 | tick u32 | kind u8 | thread u8 | arg u16 | 4 reserved bytes.
pub const REC_SIZE: usize = 16;

/// Copy the newest `max` retained entries, oldest first, into user memory
/// at `dst`. The caller must already have validated that
/// [dst, dst + max * REC_SIZE) is a writable range owned by the caller.
/// Returns the number of records copied.
pub fn copy_to_user(dst: u64, max: usize) -> usize {
    interrupts::without_interrupts(|| {
        let log = LOG.lock();
        let have = (if log.count < CAP as u64 { log.count } else { CAP as u64 }) as usize;
        let n = if max < have { max } else { have };
        let first = log.count - n as u64;
        crate::memory::with_user_access(|| {
            for i in 0..n {
                let e = &log.entries[((first + i as u64) % CAP as u64) as usize];
                let mut rec = [0u8; REC_SIZE];
                rec[0..4].copy_from_slice(&(e.seq as u32).to_le_bytes());
                rec[4..8].copy_from_slice(&(e.tick as u32).to_le_bytes());
                rec[8] = e.kind;
                rec[9] = e.thread;
                rec[10..12].copy_from_slice(&(e.arg as u16).to_le_bytes());
                // SAFETY: the caller validated the whole destination range,
                // and we are inside the stac/clac window, so this one
                // bounded copy is the only access to user memory.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        rec.as_ptr(),
                        (dst as usize + i * REC_SIZE) as *mut u8,
                        REC_SIZE,
                    );
                }
            }
        });
        n
    })
}
