//! Polling legacy RTL8139 on QEMU pc, bus 0. No IRQ handler, no user DMA.
//! One console transaction owns the device. The boot allocator reserves four
//! contiguous pages permanently: 8 KiB circular RX, four 2 KiB TX slots.
use crate::memory::BootInfoFrameAllocator;
use core::sync::atomic::{fence, Ordering};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;
use x86_64::{instructions::port::Port, structures::paging::FrameAllocator, VirtAddr};

const RING: usize = 8192;
const MTU: usize = 1514;

pub struct Card {
    pub mac: [u8; 6],
    pub enabled: bool,
    pub received: u64,
    pub rx_bytes:u64,
    pub budget: u8,
    cursor: usize,
    frame: [u8; MTU],
    pub tx: Sender,
}

pub struct Sender {
    base: u16,
    dma: usize,
    slot: u16,
    buf: [u8; MTU],
    pub sent: u64,
    pub tx_bytes:u64,
}

pub static CARD: spin::Mutex<Card> = spin::Mutex::new(Card {
    mac: [0; 6], enabled: false, received: 0, rx_bytes:0, budget: 0, cursor: 0, frame: [0; MTU],
    tx: Sender { base: 0, dma: 0, slot: 0, buf: [0; MTU], sent: 0, tx_bytes:0 },
});

pub fn prepare(offset: VirtAddr, frames: &mut BootInfoFrameAllocator) -> Option<()> {
    // SAFETY: single CPU during boot. Only enable the recognized PCI device
    // with a firmware-assigned I/O BAR and a dedicated DMA allocation.
    unsafe {
        let mut addr = Port::<u32>::new(0xcf8);
        let mut data = Port::<u32>::new(0xcfc);
        let pci = (0..32).map(|slot| 0x8000_0000u32 | (slot << 11)).find(|&id| {
            addr.write(id);
            data.read() == 0x8139_10ec
        })?;
        addr.write(pci + 0x10);
        let bar = data.read();
        if bar & 1 == 0 || !(0x1000..0xff01).contains(&(bar & !3)) { return None; }
        let base = (bar & !3) as u16;
        let phys = frames.allocate_frame()?.start_address().as_u64();
        if phys + 16384 > 1u64 << 32 { return None; }
        for i in 1..4 {
            if frames.allocate_frame()?.start_address().as_u64() != phys + i*4096 { return None; }
        }
        let dma = (offset.as_u64() + phys) as usize;
        core::ptr::write_bytes(dma as *mut u8, 0, 16384);
        addr.write(pci + 4);
        let command = data.read() as u16;
        Port::<u16>::new(0xcfc).write(command | 5);
        Port::<u8>::new(base+0x52).write(0);
        let mut cmd = Port::<u8>::new(base+0x37);
        cmd.write(0x10);
        (0..100000).find(|_| cmd.read() & 0x10 == 0)?;
        let mut card = CARD.lock();
        for i in 0..6 { card.mac[i] = Port::<u8>::new(base+i as u16).read(); }
        if card.mac[0] & 1 != 0 || card.mac == [0;6] { return None; }
        Port::<u16>::new(base+0x3c).write(0);
        Port::<u16>::new(base+0x3e).write(0xffff);
        Port::<u32>::new(base+0x30).write(phys as u32);
        for i in 0..4 {
            Port::<u32>::new(base+0x20+4*i).write(phys as u32 + 8192 + 2048*i as u32);
        }
        cmd.write(0x0c);
        // 8 KiB, wrap at ring end, physical address or broadcast only.
        Port::<u32>::new(base+0x44).write(0xe70a);
        card.tx.dma = dma;
        card.tx.base = base;
    }
    Some(())
}

impl Card {
    pub fn present(&self) -> bool { self.tx.base != 0 }

    fn receive_one(&mut self) -> Option<usize> {
        let base = self.tx.base;
        // SAFETY: only a prepared card is polled. Mask every offset into
        // the RX region, copy before releasing the packet to the NIC.
        unsafe {
            if Port::<u8>::new(base+0x37).read() & 1 != 0 { return None; }
            fence(Ordering::Acquire);
            let dma = self.tx.dma;
            let start = self.cursor;
            let byte = |i: usize| ((dma + ((start+i) % RING)) as *const u8).read_volatile();
            let ok = byte(0) & 1 != 0;
            let size = u16::from_le_bytes([byte(2),byte(3)]) as usize;
            if !(18..=MTU+4).contains(&size) {
                // Invalid descriptor: reset the receive ring, never trust its length.
                Port::<u32>::new(base+0x44).write(0xe70a);
                self.cursor = 0;
                return None;
            }
            if ok {
                for i in 0..size-4 { self.frame[i] = byte(4+i); }
                self.received += 1;
                self.rx_bytes=self.rx_bytes.saturating_add((size-4) as u64);
            }
            self.cursor = ((start + 4 + size + 3) & !3) % RING;
            fence(Ordering::Release);
            Port::<u16>::new(base+0x38).write((self.cursor as u16).wrapping_sub(16));
            Port::<u16>::new(base+0x3e).write(0xffff);
            ok.then_some(size-4)
        }
    }
}

impl Sender {
    fn ready(&self) -> bool {
        // SAFETY: descriptor 0..3, host ownership bit.
        unsafe { Port::<u32>::new(self.base+0x10+4*self.slot).read() & 0x2000 != 0 }
    }
}

pub struct Rx<'a>(&'a [u8]);
impl RxToken for Rx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R { f(self.0) }
}

impl TxToken for &mut Sender {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let n = len.max(60);
        self.buf[..n].fill(0);
        let result = f(&mut self.buf[..len]);
        let start = self.dma + RING + self.slot as usize * 2048;
        // SAFETY: exclusive host-owned slot, buffer bounded by Ethernet MTU.
        unsafe {
            for i in 0..n { ((start+i) as *mut u8).write_volatile(self.buf[i]); }
            fence(Ordering::Release);
            Port::<u32>::new(self.base+0x10+4*self.slot).write(0x80000 | n as u32);
        }
        self.slot = (self.slot+1)%4;
        self.sent += 1;
        self.tx_bytes=self.tx_bytes.saturating_add(n as u64);
        result
    }
}

impl Device for Card {
    type RxToken<'a> = Rx<'a>;
    type TxToken<'a> = &'a mut Sender;
    fn receive(&mut self, _: Instant) -> Option<(Rx<'_>, &mut Sender)> {
        if self.budget == 0 || !self.tx.ready() { return None; }
        self.budget -= 1;
        let n = self.receive_one()?;
        Some((Rx(&self.frame[..n]), &mut self.tx))
    }
    fn transmit(&mut self, _: Instant) -> Option<&mut Sender> {
        self.tx.ready().then_some(&mut self.tx)
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = MTU;
        caps
    }
}
