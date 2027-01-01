#[path = "rotation.rs"]
mod rotation;
use crate::memory;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;
use x86_64::instructions::interrupts;
use x86_64::registers::segmentation::{Segment, CS, SS};

const STACK_SIZE: usize = 16 * 1024;

// User-mode layout: each user program gets a 64 KB slot. The first page
// holds its code, the second its stack.
const USER_BASE: u64 = 0x5555_0000_0000;
const USER_SLOT: u64 = 0x1_0000;
const USER_MAX_CODE: usize = 4096;

static NEXT_USER_SLOT: AtomicU64 = AtomicU64::new(0);

struct Thread {
    /// Saved stack pointer; the full register state sits on that stack.
    rsp: u64,
    /// Capability bits granted to this thread when it was created.
    caps: u32,
    /// Syscalls this thread may call (one bit per call number). Can only shrink.
    filter: u32,
    /// Physical address of this thread's level-4 page table (0 = the kernel's own).
    cr3: u64,
    /// Top of this thread's kernel stack if it runs in ring 3, else 0.
    kstack_top: u64,
    /// Killed after a fault. The scheduler never runs a dead thread again.
    dead: bool,
    /// Index in PROGRAMS, or u8::MAX for kernel and built-in demo threads.
    program: u8,
    _stack: Box<[u8]>,
}

struct Scheduler {
    threads: Vec<Thread>,
    current: usize,
    // A short input turn must resume the ordinary rotation where it left off.
    rotation: rotation::Rotation,
}

impl Scheduler {
    fn switch(&mut self, current_rsp: u64) -> u64 {
        let n = self.threads.len();
        if n < 2 {
            return current_rsp;
        }
        self.threads[self.current].rsp = current_rsp;
        // Round-robin, skipping dead threads. Thread 0 (the kernel) is
        // never dead, so this always finds a live thread.
        let input = INPUT_PENDING.swap(false, Ordering::Relaxed);
        if input && self.current != 0 {
            self.current = 0;
        } else {
            let threads = &self.threads;
            self.current = self.rotation.next(n, crate::video::active(), |id| {
                let t = &threads[id];
                (t.dead, t.cr3 != 0 && t.program == u8::MAX)
            });
        }
        let next = &self.threads[self.current];
        if next.kstack_top != 0 {
            // The CPU must land on THIS thread's kernel stack the next time
            // it arrives from ring 3.
            crate::gdt::set_kernel_stack(next.kstack_top);
        }
        crate::memory::switch_address_space(next.cr3);
        next.rsp
    }
}

static INPUT_PENDING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn wake_input() {
    INPUT_PENDING.store(true,Ordering::Relaxed);
}

static SCHEDULER: Mutex<Option<Scheduler>> = Mutex::new(None);

/// Register the code that is running right now (kernel_main) as thread 0,
/// with every capability, because it is the kernel itself.
pub fn init() {
    interrupts::without_interrupts(|| {
        *SCHEDULER.lock() = Some(Scheduler {
            threads: alloc::vec![Thread {
                rsp: 0,
                caps: crate::syscall::CAP_ALL,
                filter: crate::syscall::FILTER_ALL, cr3: 0,
                kstack_top: 0,
                program: u8::MAX, dead: false,
                _stack: Vec::new().into_boxed_slice(),
            }],
            current: 0,
            rotation: rotation::Rotation::default(),
        });
    });
}

/// Create a kernel (ring 0) thread. It never returns.
#[allow(dead_code)]
pub fn spawn(entry: extern "C" fn() -> !, caps: u32) {
    let (stack, top) = new_guarded_stack();
    

    // Layout (high to low): 5-word interrupt frame, then 15 saved registers.
    let frame = top - 40;
    let regs = frame - 15 * 8;

    // SAFETY: both ranges lie inside the stack we just allocated and own.
    unsafe {
        let r = regs as *mut u64;
        for i in 0..15 {
            r.add(i).write(0);
        }
        let f = frame as *mut u64;
        f.add(0).write(entry as usize as u64); // RIP
        f.add(1).write(CS::get_reg().0 as u64); // CS
        f.add(2).write(0x202); // RFLAGS: interrupts enabled
        f.add(3).write(frame); // RSP after iretq
        f.add(4).write(SS::get_reg().0 as u64); // SS
    }

    interrupts::without_interrupts(|| {
        if let Some(s) = SCHEDULER.lock().as_mut() {
            s.threads.push(Thread { rsp: regs, caps, filter: crate::syscall::FILTER_ALL, cr3: 0, kstack_top: 0, program: u8::MAX, dead: false, _stack: stack });
        }
    });
}

/// Create a user-mode (ring 3) thread from machine code in kernel memory
/// at `start..end`. Returns false if it could not be set up.
pub fn spawn_user(start: usize, end: usize, caps: u32) -> bool {
    let len = end.wrapping_sub(start);
    if len == 0 || len > USER_MAX_CODE {
        return false;
    }

    let slot = NEXT_USER_SLOT.fetch_add(1, Ordering::Relaxed);
    let base = USER_BASE + slot * USER_SLOT;

    // Page 1: code. Page 2: stack. Both user-accessible.
    if memory::map_user_page(base, true).is_err()
        || memory::map_user_page(base + 0x1000, true).is_err()
    {
        return false;
    }

    // SAFETY: both pages were just mapped writable at `base`. We zero them
    // first so no leftover kernel data leaks to the app, then copy the code.
    unsafe {
        memory::with_user_access(|| {
            core::ptr::write_bytes(base as *mut u8, 0, 0x2000);
        core::ptr::copy_nonoverlapping(start as *const u8, base as *mut u8, len);
        });
    }
    let user_stack_top = base + 0x2000;

    // W^X: the code page is readable and executable but not writable; the
    // stack page is writable but not executable.
    if memory::protect_user_page(base, false, true).is_err()
        || memory::protect_user_page(base + 0x1000, true, false).is_err()
    {
        return false;
    }

    // This thread's own kernel stack (used by the CPU when it arrives from
    // ring 3). It lives on the heap, which ring 3 cannot access.
    let (kstack, top) = new_guarded_stack();
    
    let frame = top - 40;
    let regs = frame - 15 * 8;

    // SAFETY: both ranges lie inside the kernel stack we just allocated. We
    // build a frame that makes the first iretq enter ring 3 at `base`.
    unsafe {
        let r = regs as *mut u64;
        for i in 0..15 {
            r.add(i).write(0);
        }
        let f = frame as *mut u64;
        f.add(0).write(base); // RIP: start of the user code page
        f.add(1).write(crate::gdt::user_code_selector() as u64); // CS (ring 3)
        f.add(2).write(0x202); // RFLAGS: interrupts enabled, IOPL 0
        f.add(3).write(user_stack_top); // RSP: top of the user stack page
        f.add(4).write(crate::gdt::user_data_selector() as u64); // SS (ring 3)
    }

    interrupts::without_interrupts(|| {
        if let Some(s) = SCHEDULER.lock().as_mut() {
            s.threads.push(Thread { rsp: regs, caps, filter: crate::syscall::FILTER_ALL, cr3: 0, kstack_top: top, program: u8::MAX, dead: false, _stack: kstack });
            crate::audit::record(crate::audit::START, (s.threads.len() - 1) as u8, caps as u64);
            USER_BASES[s.threads.len() - 1].store(base, Ordering::Relaxed);
        }
    });
    true
}

/// Called from the timer interrupt. Never blocks: if the scheduler is
/// busy, we simply keep running the current thread.
pub fn switch(current_rsp: u64) -> u64 {
    match SCHEDULER.try_lock() {
        Some(mut guard) => match guard.as_mut() {
            Some(s) => s.switch(current_rsp),
            None => current_rsp,
        },
        None => current_rsp,
    }
}

/// Capabilities of the running thread. Fails closed: if the scheduler is
/// unavailable for any reason, the answer is "no capabilities".
pub fn current_caps() -> u32 {
    match SCHEDULER.try_lock() {
        Some(guard) => match guard.as_ref() {
            Some(s) => s.threads[s.current].caps,
            None => 0,
        },
        None => 0,
    }
}

/// Mark the running user thread dead and strip its capabilities. Returns its
/// thread number. Called from a fault handler, where interrupts are already
/// off, so taking the lock cannot deadlock. The kernel (thread 0) is never
/// killed.
pub fn kill_current() -> Option<usize> {
    let mut guard = SCHEDULER.lock();
    let s = guard.as_mut()?;
    if s.current == 0 {
        return None;
    }
    let id = s.current;
    s.threads[id].dead = true;
    s.threads[id].caps = 0;
    drop(guard);
    crate::input::release(id);
    Some(id)
}


/// Thread number of the running thread, or 255 if the scheduler is busy.
pub fn current_id() -> usize {
    match SCHEDULER.try_lock() {
        Some(guard) => guard.as_ref().map(|s| s.current).unwrap_or(255),
        None => 255,
    }
}




/// Allocate a kernel stack with an unmapped guard page below it. Returns
/// the owning buffer and the 16-byte-aligned top of the usable stack.
/// The buffer is never freed: threads never exit, and freeing a buffer
/// that contains an unmapped page would fault.
fn new_guarded_stack() -> (Box<[u8]>, u64) {
    if let Some(pair) = pool_pop() {
        return pair;
    }
    let len = STACK_SIZE + 3 * 4096;
    let stack = alloc::vec![0u8; len].into_boxed_slice();
    let base = stack.as_ptr() as u64;
    // The first 4 KB-aligned page inside the buffer becomes the guard.
    let guard = (base + 4095) & !4095;
    memory::guard_page(guard);
    let top = (base + len as u64) & !0xF;
    (stack, top)
}





/// Syscall filter of the running thread, or None if the scheduler is busy.
pub fn current_filter() -> Option<u32> {
    match SCHEDULER.try_lock() {
        Some(guard) => guard.as_ref().map(|s| s.threads[s.current].filter),
        None => None,
    }
}

/// Narrow the running thread's filter to the calls in `mask`. A filter can
/// only shrink, never grow. Returns the new filter.
pub fn narrow_filter(mask: u32) -> Option<u32> {
    match SCHEDULER.try_lock() {
        Some(mut guard) => {
            let s = guard.as_mut()?;
            let cur = s.current;
            let t = &mut s.threads[cur];
            t.filter &= mask & crate::syscall::FILTER_ALL;
            Some(t.filter)
        }
        None => None,
    }
}





/// One slot per thread: the base address of its user memory (0 = none).
static USER_BASES: [AtomicU64; 250] = [const { AtomicU64::new(0) }; 250];

/// The only user range the running thread may hand to the kernel as a
/// writable buffer: its own stack page. Returns (start, end).
pub fn current_user_buffer() -> Option<(u64, u64)> {
    let id = match SCHEDULER.try_lock() {
        Some(guard) => guard.as_ref().map(|s| s.current)?,
        None => return None,
    };
    let base = USER_BASES.get(id)?.load(Ordering::Relaxed);
    if base == 0 {
        return None;
    }
    Some((base + 0x1000, base + 0x2000))
}





/// Start a user program in its own address space at a slot-based address.
pub fn spawn_isolated(start: usize, end: usize, caps: u32) -> bool {
    let slot = NEXT_USER_SLOT.fetch_add(1, Ordering::Relaxed);
    spawn_isolated_at(start, end, caps, USER_BASE + slot * USER_SLOT)
}

/// Start a user program in its OWN address space, with code at `base` and
/// its stack in the next page. Two programs may use the same `base`: they
/// live in different page-table trees and cannot see each other.
pub fn spawn_isolated_at(start: usize, end: usize, caps: u32, base: u64) -> bool {
    spawn_flat(start, end, caps, base, None)
}

pub fn spawn_flat(
    start: usize, end: usize, caps: u32, base: u64,
    image: Option<(u8, [u8; 32])>,
) -> bool {
    let len = end.wrapping_sub(start);
    if len == 0 || len > USER_MAX_CODE {
        return false;
    }

    let p4 = match memory::new_address_space() {
        Some(p) => p,
        None => return false,
    };

    // Code page: readable and executable, never writable (W^X from the start).
    let code_frame = match memory::map_user_in(p4, base, false, true) {
        Some(f) => f,
        None => {
            if memory::destroy_address_space(p4).is_err() {
                REAP_FAILED.fetch_add(1, Ordering::Relaxed);
            }
            return false;
        }
    };
    // Stack page: writable, never executable.
    if memory::map_user_in(p4, base + 0x1000, true, false).is_none() {
        if memory::destroy_address_space(p4).is_err() {
            REAP_FAILED.fetch_add(1, Ordering::Relaxed);
        }
        return false;
    }

    // SAFETY: start..end are this kernel image's own program bytes, and the
    // length was checked above.
    let code = unsafe { core::slice::from_raw_parts(start as *const u8, len) };
    memory::copy_to_frame(code_frame, 0, code);
    let user_stack_top = base + 0x2000;

    // This thread's own guarded kernel stack (used when it arrives from ring 3).
    let (kstack, top) = new_guarded_stack();
    let frame = top - 40;
    let regs = frame - 15 * 8;

    // SAFETY: both ranges lie inside the kernel stack we just allocated. We
    // build a frame that makes the first iretq enter ring 3 at `base`.
    unsafe {
        let r = regs as *mut u64;
        for i in 0..15 {
            r.add(i).write(0);
        }
        let f = frame as *mut u64;
        f.add(0).write(base); // RIP: start of the code page
        f.add(1).write(crate::gdt::user_code_selector() as u64); // CS (ring 3)
        f.add(2).write(0x202); // RFLAGS: interrupts enabled, IOPL 0
        f.add(3).write(user_stack_top); // RSP: top of the stack page
        f.add(4).write(crate::gdt::user_data_selector() as u64); // SS (ring 3)
    }

    interrupts::without_interrupts(|| {
        if let Some(s) = SCHEDULER.lock().as_mut() {
            s.threads.push(Thread {
                rsp: regs,
                caps,
                filter: crate::syscall::FILTER_ALL,
                cr3: p4.start_address().as_u64(),
                kstack_top: top,
                program: image.as_ref().map_or(u8::MAX, |m| m.0),
                dead: false,
                _stack: kstack,
            });
            let idx = s.threads.len() - 1;
            if let Some((_, digest)) = image {
                crate::audit::record_launch(idx as u8, caps, &digest);
            } else {
                crate::audit::record(crate::audit::START, idx as u8, u64::from(caps));
            }
            register_range(idx, 0, base, base + 0x1000, false);
            register_range(idx, 1, base + 0x1000, base + 0x2000, true);
            if let Some(slot) = USER_BASES.get(idx) {
                slot.store(base, Ordering::Relaxed);
            }
        }
    });
    true
}

/// Page-table root of the thread created most recently (0 if none).
pub fn last_cr3() -> u64 {
    match SCHEDULER.try_lock() {
        Some(guard) => guard
            .as_ref()
            .and_then(|s| s.threads.last())
            .map(|t| t.cr3)
            .unwrap_or(0),
        None => 0,
    }
}


/// The whole user range of the running thread: its code page and its stack
/// page. Reading from it is safe; writing is only allowed in the stack page.
pub fn current_user_region() -> Option<(u64, u64)> {
    let id = match SCHEDULER.try_lock() {
        Some(guard) => guard.as_ref().map(|s| s.current)?,
        None => return None,
    };
    let base = USER_BASES.get(id)?.load(Ordering::Relaxed);
    if base == 0 {
        return None;
    }
    Some((base, base + 0x2000))
}

const MAX_THREADS: usize = 250;
const MAX_RANGES: usize = 6;
/// Per thread, up to MAX_RANGES user ranges, each stored as three values:
/// start, end, and whether the range is writable.
static RANGES: [AtomicU64; MAX_THREADS * MAX_RANGES * 3] =
    [const { AtomicU64::new(0) }; MAX_THREADS * MAX_RANGES * 3];

fn register_range(tid: usize, k: usize, start: u64, end: u64, writable: bool) {
    if tid >= MAX_THREADS || k >= MAX_RANGES {
        return;
    }
    let b = (tid * MAX_RANGES + k) * 3;
    RANGES[b].store(start, Ordering::Relaxed);
    RANGES[b + 1].store(end, Ordering::Relaxed);
    RANGES[b + 2].store(writable as u64, Ordering::Relaxed);
}

/// True if [ptr, ptr + len) lies ENTIRELY inside ONE range that belongs to the
/// running thread, and that range is writable when `need_write` is set. Any
/// overflow, empty range, unknown thread, or busy scheduler gives false.
pub fn user_range_ok(ptr: u64, len: u64, need_write: bool) -> bool {
    let tid = match SCHEDULER.try_lock() {
        Some(guard) => match guard.as_ref() {
            Some(s) => s.current,
            None => return false,
        },
        None => return false,
    };
    if tid >= MAX_THREADS || len == 0 {
        return false;
    }
    let stop = match ptr.checked_add(len) {
        Some(s) => s,
        None => return false,
    };
    for k in 0..MAX_RANGES {
        let b = (tid * MAX_RANGES + k) * 3;
        let s = RANGES[b].load(Ordering::Relaxed);
        let e = RANGES[b + 1].load(Ordering::Relaxed);
        let w = RANGES[b + 2].load(Ordering::Relaxed) != 0;
        if e == 0 {
            continue;
        }
        if ptr >= s && stop <= e && (!need_write || w) {
            return true;
        }
    }
    false
}

/// Start a thread in an address space that has already been built: enter ring 3
/// at `entry` with the stack pointer at `user_sp`, and record its ranges.
pub fn spawn_prepared(
    cr3: u64,
    entry: u64,
    user_sp: u64,
    caps: u32,
    ranges: &[(u64, u64, bool)],
    program: u8,
    digest: [u8; 32],
) -> bool {
    let (kstack, top) = new_guarded_stack();
    let frame = top - 40;
    let regs = frame - 15 * 8;

    // SAFETY: both ranges lie inside the kernel stack we just allocated. We
    // build a frame that makes the first iretq enter ring 3 at `entry`.
    unsafe {
        let r = regs as *mut u64;
        for i in 0..15 {
            r.add(i).write(0);
        }
        let f = frame as *mut u64;
        f.add(0).write(entry);
        f.add(1).write(crate::gdt::user_code_selector() as u64);
        f.add(2).write(0x202);
        f.add(3).write(user_sp);
        f.add(4).write(crate::gdt::user_data_selector() as u64);
    }

    interrupts::without_interrupts(|| {
        if let Some(s) = SCHEDULER.lock().as_mut() {
            s.threads.push(Thread {
                rsp: regs,
                caps,
                filter: crate::syscall::FILTER_ALL,
                cr3,
                program,
                kstack_top: top,
                dead: false,
                _stack: kstack,
            });
            let idx = s.threads.len() - 1;
            crate::audit::record_launch(idx as u8, caps, &digest);
            for (k, r) in ranges.iter().enumerate() {
                register_range(idx, k, r.0, r.1, r.2);
            }
        }
    });
    true
}



/// Thread number of the most recently created thread (usize::MAX if unknown).
pub fn last_thread_id() -> usize {
    match SCHEDULER.try_lock() {
        Some(guard) => guard
            .as_ref()
            .map(|s| s.threads.len().saturating_sub(1))
            .unwrap_or(usize::MAX),
        None => usize::MAX,
    }
}

// ---- M1e-3: reclaiming finished threads ----

const STACK_BYTES: usize = STACK_SIZE + 3 * 4096;
const HEAP_MARGIN: usize = 48 * 1024;
const POOL_CAP: usize = 64;

/// Set once a finished thread's memory has been claimed by the reaper.
static REAPED: [core::sync::atomic::AtomicBool; MAX_THREADS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; MAX_THREADS];
static REAPED_TOTAL: AtomicU64 = AtomicU64::new(0);
static REAP_FAILED: AtomicU64 = AtomicU64::new(0);
/// Kernel stacks of finished threads, scrubbed and ready for reuse. A stack is
/// NEVER dropped: it has an unmapped guard page inside, so giving it back to
/// the heap allocator would make the allocator fault later.
static STACK_POOL: Mutex<[Option<(Box<[u8]>, u64)>; POOL_CAP]> =
    Mutex::new([const { None }; POOL_CAP]);

fn pool_pop() -> Option<(Box<[u8]>, u64)> {
    interrupts::without_interrupts(|| {
        let mut pool = STACK_POOL.lock();
        for slot in pool.iter_mut() {
            if slot.is_some() {
                return slot.take();
            }
        }
        None
    })
}

pub fn pool_len() -> usize {
    interrupts::without_interrupts(|| STACK_POOL.lock().iter().filter(|s| s.is_some()).count())
}

/// Scrub a finished thread's kernel stack (everything except the unmapped
/// guard page) and put it in the pool.
fn pool_push(stack: Box<[u8]>, top: u64) {
    let base = stack.as_ptr() as u64;
    let len = stack.len() as u64;
    let guard = (base + 4095) & !4095;
    // SAFETY: [base, guard) and [guard + 4096, base + len) lie inside this
    // block, which the reaper now owns exclusively. The guard page itself is
    // skipped because it is unmapped.
    unsafe {
        core::ptr::write_bytes(base as *mut u8, 0, (guard - base) as usize);
        core::ptr::write_bytes(
            (guard + 4096) as *mut u8,
            0,
            (base + len - (guard + 4096)) as usize,
        );
    }
    let mut cell = Some(stack);
    interrupts::without_interrupts(|| {
        let mut pool = STACK_POOL.lock();
        for slot in pool.iter_mut() {
            if slot.is_none() {
                if let Some(s) = cell.take() {
                    *slot = Some((s, top));
                }
                break;
            }
        }
    });
    if let Some(s) = cell {
        // The pool is full: keep the block forever instead of dropping it.
        core::mem::forget(s);
    }
}

fn clear_ranges(idx: usize) {
    for k in 0..MAX_RANGES {
        register_range(idx, k, 0, 0, false);
    }
    if let Some(b) = USER_BASES.get(idx) {
        b.store(0, Ordering::Relaxed);
    }
}

/// Free everything a finished user thread still holds: its address space and
/// its kernel stack. Called by the audit monitor thread, and by `stress`.
/// A thread is claimed under the scheduler lock, so it is reaped only once.
/// The running thread is never reaped. Returns how many threads were reaped.
pub fn reap_pending() -> usize {
    let mut count = 0usize;
    loop {
        let claim = interrupts::without_interrupts(|| {
            let mut guard = SCHEDULER.lock();
            let s = guard.as_mut()?;
            let cur = s.current;
            for idx in 1..s.threads.len() {
                if idx == cur || idx >= MAX_THREADS {
                    continue;
                }
                if REAPED[idx].load(Ordering::Relaxed) {
                    continue;
                }
                let t = &mut s.threads[idx];
                if t.dead && t.cr3 != 0 {
                    REAPED[idx].store(true, Ordering::Relaxed);
                    let stack = core::mem::replace(&mut t._stack, Vec::new().into_boxed_slice());
                    return Some((idx, t.cr3, t.kstack_top, stack));
                }
            }
            None
        });
        let (idx, cr3, top, stack) = match claim {
            Some(c) => c,
            None => break,
        };

        let frame = x86_64::structures::paging::PhysFrame::containing_address(
            x86_64::PhysAddr::new(cr3),
        );
        let freed = match memory::destroy_address_space(frame) {
            Ok(n) => n,
            Err(_) => {
                REAP_FAILED.fetch_add(1, Ordering::Relaxed);
                0
            }
        };
        crate::files::close_reader(idx);
        clear_ranges(idx);
        pool_push(stack, top);
        crate::audit::record(crate::audit::REAP, idx as u8, freed as u64);
        REAPED_TOTAL.fetch_add(1, Ordering::Relaxed);
        REAP_DONE[idx].store(true, Ordering::Relaxed);
        count += 1;
    }
    count
}

pub fn is_reaped(tid: usize) -> bool {
    tid < MAX_THREADS && REAP_DONE[tid].load(Ordering::Relaxed)
}

pub fn reaped_total() -> u64 {
    REAPED_TOTAL.load(Ordering::Relaxed)
}

pub fn reap_failures() -> u64 {
    REAP_FAILED.load(Ordering::Relaxed)
}

/// (threads ever started, threads still alive)
pub fn thread_stats() -> (usize, usize) {
    match SCHEDULER.try_lock() {
        Some(g) => g
            .as_ref()
            .map(|s| (s.threads.len(), s.threads.iter().filter(|t| !t.dead).count()))
            .unwrap_or((0, 0)),
        None => (0, 0),
    }
}

/// Can another program be started? Checks for a free thread number, a kernel
/// stack (pooled, or enough heap for a new one) and enough physical frames.
pub fn admission() -> Result<(), &'static [u8]> {
    let n = match SCHEDULER.try_lock() {
        Some(g) => g.as_ref().map(|s| s.threads.len()).unwrap_or(0),
        None => return Err(b"scheduler busy"),
    };
    if n >= MAX_THREADS {
        return Err(b"no thread numbers left");
    }
    if pool_len() == 0 && crate::allocator::heap_free() < STACK_BYTES + HEAP_MARGIN {
        return Err(b"out of kernel memory");
    }
    if crate::memory::frames_free() < 64 {
        return Err(b"out of frames");
    }
    Ok(())
}

/// Snapshot up to three rows and one lookahead for the four-line shell.
pub fn process_page(first: usize) -> [Option<(usize, u8, u32)>; 4] {
    interrupts::without_interrupts(|| {
        let mut page = [None; 4];
        let guard = SCHEDULER.lock();
        if let Some(s) = guard.as_ref() {
            let live = s.threads.iter().enumerate().skip(first)
                .filter(|(_, t)| !t.dead && t.cr3 != 0);
            for (row, (id, t)) in page.iter_mut().zip(live) {
                *row = Some((id, t.program, t.caps));
            }
        }
        page
    })
}

/// Console only: end another user thread. Refuses thread 0, kernel threads,
/// the running thread and anything already dead. The thread is never scheduled
/// again; the reaper then frees its memory.
pub fn kill_thread(id: usize) -> bool {
    interrupts::without_interrupts(|| {
        let mut guard = SCHEDULER.lock();
        let s = match guard.as_mut() {
            Some(s) => s,
            None => return false,
        };
        if id == 0 || id >= s.threads.len() || id == s.current {
            return false;
        }
        let t = &mut s.threads[id];
        if t.dead || t.cr3 == 0 {
            return false;
        }
        t.dead = true;
        t.caps = 0;
        true
    })
}




/// Set once a finished thread's memory has been completely returned. (REAPED
/// only says that a reaper has claimed the thread.)
static REAP_DONE: [core::sync::atomic::AtomicBool; MAX_THREADS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; MAX_THREADS];


