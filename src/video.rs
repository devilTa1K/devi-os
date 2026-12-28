//! QEMU Standard VGA (1234:1111). Reserve a supervisor-only MMIO window
//! before cloning any address spaces. Leave the adapter in text mode until desk.
use core::sync::atomic::{AtomicBool, AtomicU16, Ordering::*};
use x86_64::{VirtAddr, PhysAddr, instructions::port::Port};
use x86_64::structures::paging::{Page, PhysFrame, Size4KiB, Mapper, OffsetPageTable, PageTableFlags as F};
pub const W: usize = 1024;
pub const H: usize = 768;
const BASE: u64 = 0xffff_c480_0000_0000;
static READY: AtomicBool = AtomicBool::new(false);
static ACTIVE: AtomicBool = AtomicBool::new(false);
static CELLS: [AtomicU16; 2000] = [const { AtomicU16::new(0) }; 2000];

fn pci(slot: u32, offset: u32) -> u32 {
    // SAFETY: read-only PCI configuration space query on bus zero, function zero.
    unsafe {
        Port::<u32>::new(0xcf8).write(0x8000_0000 | (slot << 11) | offset);
        Port::<u32>::new(0xcfc).read()
    }
}

fn reg(index: u16, write: Option<u16>) -> u16 {
    // SAFETY: only called on the supported adapter with serialized index access.
    unsafe {
        Port::<u16>::new(0x1ce).write(index);
        let mut data = Port::<u16>::new(0x1cf);
        if let Some(value) = write { data.write(value); }
        data.read()
    }
}

pub fn prepare(mapper: &mut OffsetPageTable<'_>, frames: &mut crate::memory::BootInfoFrameAllocator, nx: bool) {
    let Some(slot) = (0..32).find(|&s| pci(s, 0) == 0x1111_1234) else { return; };
    let bar = pci(slot, 0x10);
    let addr = (bar & !15) as u64;
    if !nx || bar & 7 != 0 || addr < 0x1000_0000 || addr + (W*H*4) as u64 > 1u64 << 32
        || pci(slot, 4) & 2 == 0 || !(0xb0c2..=0xb0c5).contains(&reg(0,None)) { return; }
    for off in (0..(W*H*4) as u64).step_by(4096) {
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(BASE + off));
        let frame = PhysFrame::containing_address(PhysAddr::new(addr + off));
        let flags = F::PRESENT | F::WRITABLE | F::NO_EXECUTE | F::NO_CACHE | F::WRITE_THROUGH;
        // SAFETY: fixed QEMU framebuffer BAR, aligned, distinct from RAM.
        let result = unsafe { mapper.map_to_with_table_flags(page, frame, flags,
            F::PRESENT | F::WRITABLE, frames) };
        match result { Ok(flush) => flush.flush(), Err(_) => return }
    }
    READY.store(true, Release);
}

pub fn active() -> bool { ACTIVE.load(Acquire) }

pub fn start() -> bool {
    if active() { return true; }
    if !READY.load(Acquire) { return false; }
    x86_64::instructions::interrupts::without_interrupts(|| {
        for (i, c) in CELLS.iter().enumerate() {
            // SAFETY: 80x25 aligned VGA text cells, while still in text mode.
            c.store(unsafe { (crate::VGA as *const u16).add(i).read_volatile() }, Relaxed);
        }
        reg(4, Some(0));
        reg(1, Some(W as u16));
        reg(2, Some(H as u16));
        reg(3, Some(32));
        if reg(1,None) != W as u16 || reg(2,None) != H as u16 || reg(3,None) != 32 {
            return false;
        }
        reg(4, Some(0x41)); // enabled, linear framebuffer
        reg(6, Some(W as u16));
        reg(8, Some(0));
        reg(9, Some(0));
        ACTIVE.store(true, Release);
        true
    })
}

pub fn cell(i: usize) -> [u8; 2] { CELLS[i].load(Relaxed).to_le_bytes() }
pub fn put(i: usize, ch: u8, color: u8) {
    CELLS[i].store(u16::from_le_bytes([ch, color]), Relaxed);
}

pub fn present(frame: &[u32; W*H], x: usize, y: usize, w: usize, h: usize) {
    if !active() || x >= W || y >= H { return; }
    let width = w.min(W-x);
    let height = h.min(H-y);
    let rows = if width == W { 1 } else { height };
    let count = if width == W { width*height } else { width };
    for row in 0..rows {
        let offset = (y+row)*W + x;
        // SAFETY: equal bounded spans in disjoint RAM and device memory.
        // Explicit string stores keep the compiler from eliding MMIO writes.
        unsafe {
            core::arch::asm!("cld", "rep movsd",
                inout("rsi") frame.as_ptr().add(offset) => _,
                inout("rdi") (BASE as *mut u32).add(offset) => _,
                inout("rcx") count => _, options(nostack));
        }
    }
}
