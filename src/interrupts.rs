use core::sync::atomic::{AtomicU64, Ordering};
use lazy_static::lazy_static;
use pic8259::ChainedPics;
use spin::Mutex;
use x86_64::structures::idt::{InterruptDescriptorTable, InterruptStackFrame};
use x86_64::VirtAddr;

// Remap the PIC to 32..47 so IRQs don't collide with CPU exceptions (0..31).
pub const PIC_1_OFFSET: u8 = 32;
pub const PIC_2_OFFSET: u8 = PIC_1_OFFSET + 8;

// SAFETY: the offsets are valid and do not overlap CPU exceptions.
pub static PICS: Mutex<ChainedPics> =
    Mutex::new(unsafe { ChainedPics::new(PIC_1_OFFSET, PIC_2_OFFSET) });

#[derive(Debug, Clone, Copy)]
#[repr(u8)]
pub enum InterruptIndex {
    Timer = PIC_1_OFFSET,
    Keyboard,
    Mouse = PIC_2_OFFSET + 4,
}

impl InterruptIndex {
    fn as_u8(self) -> u8 {
        self as u8
    }
}

static TICKS: AtomicU64 = AtomicU64::new(0);
static SLICES: AtomicU64 = AtomicU64::new(0);

// PIT input is 1,193,182 Hz. Use 16 short scheduling quanta per legacy
// timer tick, preserving the timebase for login limits, audit and smoltcp.
const DIVISOR: u16 = 4096;
const PER_TICK: u64 = 65536 / DIVISOR as u64;

pub fn init_timer() {
    use x86_64::instructions::port::Port;
    // SAFETY: single CPU at boot before enabling interrupts. Channel 0
    // generates IRQ0. Channel 2 (speaker) is left alone.
    unsafe {
        Port::<u8>::new(0x43).write(0x34); // low/high, rate generator
        let mut ch = Port::<u8>::new(0x40);
        ch.write(DIVISOR as u8);
        ch.write((DIVISOR >> 8) as u8);
    }
}

lazy_static! {
    static ref IDT: InterruptDescriptorTable = {
        let mut idt = InterruptDescriptorTable::new();
        idt.breakpoint.set_handler_fn(breakpoint_handler);
        idt.page_fault.set_handler_fn(page_fault_handler);
        idt.general_protection_fault.set_handler_fn(gp_fault_handler);
        // SAFETY: the index must be valid in the TSS. gdt.rs puts the
        // emergency stack in exactly this slot.
        unsafe {
            idt.double_fault
                .set_handler_fn(double_fault_handler)
                .set_stack_index(crate::gdt::DOUBLE_FAULT_IST_INDEX);
        }
        // SAFETY: timer_entry is a naked function that saves and restores
        // every register and ends with iretq, as an interrupt entry must.
        unsafe {
            idt[InterruptIndex::Timer.as_u8()]
                .set_handler_addr(VirtAddr::new(timer_entry as *const () as usize as u64));
        }
        idt[InterruptIndex::Keyboard.as_u8()].set_handler_fn(keyboard_interrupt_handler);
        idt[InterruptIndex::Mouse.as_u8()].set_handler_fn(mouse_interrupt_handler);
        // SAFETY: syscall_entry is a naked function that preserves every
        // register except rax and ends with iretq, as a gate must.
        unsafe {
            idt[0x80u8].set_handler_addr(VirtAddr::new(crate::syscall::syscall_entry as *const () as usize as u64))
                .set_privilege_level(x86_64::PrivilegeLevel::Ring3);
        }
        idt
    };
}

pub fn init_idt() {
    IDT.load();
}

extern "x86-interrupt" fn breakpoint_handler(_stack_frame: InterruptStackFrame) {
    crate::put_str(18, 26, b"EXCEPTION: BREAKPOINT (handled)", crate::CYAN);
}

extern "x86-interrupt" fn double_fault_handler(
    _stack_frame: InterruptStackFrame,
    _error_code: u64,
) -> ! {
    if crate::memory::is_guard_address(x86_64::registers::control::Cr2::read_raw()) {
        crate::put_str(22, 26, b"KERNEL STACK OVERFLOW - GUARD PAGE HIT", crate::RED);
    } else {
        crate::put_str(22, 26, b"EXCEPTION: DOUBLE FAULT (caught safely)", crate::RED);
    }
    loop {
        x86_64::instructions::hlt();
    }
}

/// Timer interrupt entry. Saves all general-purpose registers, asks the
/// scheduler which stack to run next, switches to it and returns with iretq.
/// At the call, rsp is 16-byte aligned: the CPU aligns it, pushes 5 words
/// (40 bytes) and we push 15 more (120 bytes), which totals 160 bytes.
#[unsafe(naked)]
extern "C" fn timer_entry() {
    core::arch::naked_asm!(
        "push rax",
        "push rbx",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push rbp",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov rdi, rsp",
        "call {handler}",
        "mov rsp, rax",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rbp",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rbx",
        "pop rax",
        "iretq",
        handler = sym timer_handler,
    );
}

// Sample whether the interrupted thread was halted in a kernel idle loop.
static SLEEPERS:AtomicU64=AtomicU64::new(0);
static IDLE:AtomicU64=AtomicU64::new(0);
static BUSY_PERCENT:AtomicU64=AtomicU64::new(0);
pub fn cpu_percent()->u64 {BUSY_PERCENT.load(Ordering::Relaxed)}
pub fn sleep_until_irq() {
    let bit=1u64.checked_shl(crate::scheduler::current_id() as u32).unwrap_or(0);
    SLEEPERS.fetch_or(bit,Ordering::Relaxed);
    x86_64::instructions::interrupts::enable_and_hlt();
    SLEEPERS.fetch_and(!bit,Ordering::Relaxed);
}
extern "C" fn timer_handler(current_rsp: u64) -> u64 {
    let slice = SLICES.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    let bit=1u64.checked_shl(crate::scheduler::current_id() as u32).unwrap_or(0);
    if SLEEPERS.load(Ordering::Relaxed)&bit!=0 {IDLE.fetch_add(1,Ordering::Relaxed);}
    if slice%288==0 {
        let idle=IDLE.swap(0,Ordering::Relaxed).min(288);
        BUSY_PERCENT.store((288-idle)*100/288,Ordering::Relaxed);
    }
    if slice % PER_TICK == 0 {
        let ticks = TICKS.fetch_add(1, Ordering::Relaxed) + 1;
        crate::put_num(24, 14, ticks, crate::GRAY);
        crate::wan::on_tick();
        crate::audio::tick(ticks);
        crate::media::tick();
        crate::dfir::tick();
        if ticks % 18 == 0 { crate::ops::wake(); }
        if ticks % 12 == 0 { crate::mouse::request(crate::mouse::CLOCK); }
    }

    // SAFETY: we are ending the timer interrupt we are handling. This must
    // happen before we switch threads, or the PIC never sends another tick.
    unsafe {
        PICS.lock().notify_end_of_interrupt(InterruptIndex::Timer.as_u8());
    }

    crate::scheduler::switch(current_rsp)
}

extern "x86-interrupt" fn mouse_interrupt_handler(_frame: InterruptStackFrame) {
    crate::mouse::interrupt();
    // SAFETY: acknowledge the current slave IRQ and its cascade.
    unsafe { PICS.lock().notify_end_of_interrupt(InterruptIndex::Mouse.as_u8()); }
}

extern "x86-interrupt" fn keyboard_interrupt_handler(_stack_frame: InterruptStackFrame) {
    crate::mouse::interrupt();
    // SAFETY: we are ending the keyboard interrupt we are handling.
    unsafe {
        PICS.lock().notify_end_of_interrupt(InterruptIndex::Keyboard.as_u8());
    }
}




// ---- Stage 6c: a fault in ring 3 kills only the offending thread ----

static KILLS: AtomicU64 = AtomicU64::new(0);

/// True if the fault came from ring 3 (an app), false if from ring 0.
fn came_from_ring3(frame: &InterruptStackFrame) -> bool {
    // SAFETY: InterruptStackFrame is a transparent wrapper around the
    // 5-word frame the CPU pushed: [rip, cs, rflags, rsp, ss]. Word 1 is CS,
    // and its low two bits are the privilege level the fault came from.
    let cs = unsafe { core::ptr::read_volatile((frame as *const InterruptStackFrame as *const u64).add(1)) };
    cs & 3 == 3
}

fn handle_fault(frame: &InterruptStackFrame, name: &[u8]) -> ! {
    if !came_from_ring3(frame) {
        // A fault inside the kernel is a kernel bug. Do not continue.
        crate::put_str(21, 54, b"KERNEL FAULT - HALTED", crate::RED);
        loop {
            x86_64::instructions::hlt();
        }
    }

    if let Some(id) = crate::scheduler::kill_current() {
        crate::audit::record(crate::audit::KILL, id as u8, match name[0] { b'G' => 13, b'N' => 15, b'W' => 16, _ => 14 });
        let n = KILLS.fetch_add(1, Ordering::Relaxed) + 1;
        crate::put_num(24, 43, n, crate::RED);
        crate::put_str(23, 30, b"Last kill: thread ", crate::GRAY);
        crate::put_char(23, 48, b'0' + (id % 10) as u8, crate::WHITE);
        crate::put_str(23, 50, name, crate::RED);
    }

    // The thread is marked dead. Let the timer interrupt preempt this
    // handler; the scheduler will never run the dead thread again.
    x86_64::instructions::interrupts::enable();
    loop {
        x86_64::instructions::hlt();
    }
}

extern "x86-interrupt" fn page_fault_handler(
    stack_frame: InterruptStackFrame,
    error_code: x86_64::structures::idt::PageFaultErrorCode,
) {
    use x86_64::structures::idt::PageFaultErrorCode as E;
    let name: &[u8] = if error_code.contains(E::INSTRUCTION_FETCH) {
        b"NX VIOLATION (exec)   "
    } else if error_code.contains(E::CAUSED_BY_WRITE) && error_code.contains(E::PROTECTION_VIOLATION) {
        b"WRITE DENIED (RO)     "
    } else {
        b"PAGE FAULT (memory)   "
    };
    let addr = x86_64::registers::control::Cr2::read_raw();
    if !came_from_ring3(&stack_frame) && (0x5555_0000_0000..0x5556_0000_0000).contains(&addr) {
        crate::put_str(21, 40, b"SMAP BLOCKED KERNEL - HALTED", crate::RED);
        loop {
            x86_64::instructions::hlt();
        }
    }
    handle_fault(&stack_frame, name);
}

extern "x86-interrupt" fn gp_fault_handler(stack_frame: InterruptStackFrame, _error_code: u64) {
    handle_fault(&stack_frame, b"GENERAL PROTECTION    ");
}



/// Timer ticks since boot (used to timestamp audit entries).
pub fn ticks() -> u64 {
    TICKS.load(Ordering::Relaxed)
}






/// Kill the running thread for calling a syscall outside its filter.
pub fn filter_kill() -> ! {
    if let Some(id) = crate::scheduler::kill_current() {
        crate::audit::record(crate::audit::KILL, id as u8, 17);
        let n = KILLS.fetch_add(1, Ordering::Relaxed) + 1;
        crate::put_num(24, 43, n, crate::RED);
        crate::put_str(23, 30, b"Last kill: thread ", crate::GRAY);
        crate::put_char(23, 48, b'0' + (id % 10) as u8, crate::WHITE);
        crate::put_str(23, 50, b"SYSCALL FILTER        ", crate::RED);
    }
    // The thread is marked dead. Let the timer interrupt preempt us; the
    // scheduler will never run the dead thread again.
    x86_64::instructions::interrupts::enable();
    loop {
        x86_64::instructions::hlt();
    }
}

// ---- M1d-1: a program ends itself with SYS_EXIT ----

static EXITS: AtomicU64 = AtomicU64::new(0);

/// End the running thread normally (SYS_EXIT). Unlike a kill it is not a
/// violation. The thread is marked finished and never scheduled again; its
/// memory is NOT freed yet (M1e). A thread that cannot exit (the kernel's own
/// thread 0) gets DENIED back instead.
pub fn exit_thread(code: u64) -> u64 {
    match crate::scheduler::kill_current() {
        Some(id) => {
            crate::audit::record(crate::audit::EXIT, id as u8, code);
            let n = EXITS.fetch_add(1, Ordering::Relaxed) + 1;
            crate::put_num(24, 66, n, crate::WHITE);
            crate::put_str(24, 62, b"Exited:", crate::GRAY);
        }
        None => return crate::syscall::DENIED,
    }
    // Let the timer interrupt preempt us; the scheduler never resumes this
    // thread, so control never returns to user mode.
    x86_64::instructions::interrupts::enable();
    loop {
        x86_64::instructions::hlt();
    }
}
