//! i8042 auxiliary port, IRQ12. Decode only three bytes in interrupt context.
//! All window operations and drawing run on the executor.
use crate::pointer::{Decoder, Motion};
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering::*};
use crossbeam_queue::ArrayQueue;
use futures_util::task::AtomicWaker;
use spin::{Mutex, Once};
use x86_64::instructions::port::Port;

static QUEUE: Once<ArrayQueue<Motion>> = Once::new();
static DECODER: Mutex<Decoder> = Mutex::new(Decoder::new());
static WAKER: AtomicWaker = AtomicWaker::new();
static ENABLED: AtomicBool = AtomicBool::new(false);
// Keep concurrent timer, playback and input requests when coalescing.
pub const INPUT:u8=1;
pub const FULL:u8=2;
pub const CLOCK:u8=4;
pub const PLAYBACK:u8=8;
pub const CLIENT:u8=16;
static REFRESH: AtomicU8 = AtomicU8::new(0);

pub fn enabled() -> bool { ENABLED.load(Relaxed) }
pub fn redraw() {
    request(FULL);
}
pub fn redraw_input() { request(INPUT); }
pub fn request(level: u8) {
    if crate::video::active() && REFRESH.fetch_or(level, Release) == 0 { WAKER.wake(); }
}

fn status() -> u8 {
    // SAFETY: i8042 status register has no read side effects.
    unsafe { Port::<u8>::new(0x64).read() }
}
fn put(port: u16, byte: u8) -> Option<()> {
    for _ in 0..100_000 {
        if status() & 2 == 0 {
            // SAFETY: bounded boot-only transaction on the controller.
            unsafe { Port::<u8>::new(port).write(byte); }
            return Some(());
        }
    }
    None
}
fn get() -> Option<u8> {
    for _ in 0..100_000 {
        if status() & 1 != 0 {
            // SAFETY: data ready, interrupts disabled during initialization.
            return Some(unsafe { Port::<u8>::new(0x60).read() });
        }
    }
    None
}

fn configure() -> Option<()> {
    put(0x64, 0xa8)?;
    put(0x64, 0x20)?;
    let cfg = get()?;
    put(0x64, 0x60)?;
    put(0x60, (cfg | 3) & !0x20)?;
    for cmd in [0xf6, 0xf4] {
        put(0x64, 0xd4)?;
        put(0x60, cmd)?;
        if get()? != 0xfa { return None; }
    }
    Some(())
}

pub fn init() {
    QUEUE.call_once(|| ArrayQueue::new(128));
    // Stop keyboard delivery during controller replies. Restore on every path.
    if put(0x64, 0xad).is_none() { return; }
    for _ in 0..32 {
        if status() & 1 == 0 { break; }
        let _ = get();
    }
    let ok = configure().is_some();
    let _ = put(0x64, 0xae);
    if ok {
        // SAFETY: preserve the existing PIC masks except cascade and IRQ12.
        unsafe {
            let mut pics = crate::interrupts::PICS.lock();
            let [a,b] = pics.read_masks();
            pics.write_masks(a & !4, b & !16);
        }
        ENABLED.store(true, Release);
    }
}

pub fn interrupt() {
    let flags = status();
    if flags & 1 == 0 { return; }
    // SAFETY: a byte is pending. Route by device even if both IRQs fired.
    let b = unsafe { Port::<u8>::new(0x60).read() };
    if flags & 0xc0 != 0 { *DECODER.lock() = Decoder::new(); return; }
    if flags & 0x20 == 0 {
        crate::task::keyboard::add_scancode(b);
        crate::scheduler::wake_input();
    } else if let Some(event) = DECODER.lock().feed(b) {
        if crate::video::active() {
            if let Some(q) = QUEUE.get() {
                // Preserve the most recent button state under load.
                let _ = q.force_push(event);
                crate::scheduler::wake_input();
                WAKER.wake();
            }
        }
    }
}

pub async fn run() {
    use core::task::Poll;
    let queue = QUEUE.get().expect("mouse queue");
    loop {
        core::future::poll_fn(|cx| {
            WAKER.register(cx.waker());
            if REFRESH.load(Acquire) != 0 || !queue.is_empty() {
                Poll::Ready(())
            } else { Poll::Pending }
        }).await;
        let refresh = REFRESH.swap(0, AcqRel);
        crate::gui::poll(queue, refresh);
        // Never drain a stream of frames inside one executor poll. Register
        // before checking again so an IRQ during composition cannot be lost.
        let mut yielded = false;
        core::future::poll_fn(|cx| {
            if yielded { return Poll::Ready(()); }
            yielded = true;
            WAKER.register(cx.waker());
            if REFRESH.load(Acquire) != 0 || !queue.is_empty() { WAKER.wake(); }
            Poll::Pending
        }).await;
    }
}
