//! Opt-in QEMU i440fx only. Primary IDE slave, LBA 0 signature,
//! LBA 1 and 2 alternating complete snapshots. Never format in the guest.
use crate::services::Slots;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use sha2::{Digest, Sha256};
use x86_64::instructions::port::Port;

const LABEL: &[u8; 16] = b"DT-NOTES-V1-QEMU";
const MAGIC: &[u8; 8] = b"DTNOTE01";
static ONLINE: AtomicBool = AtomicBool::new(false);
static FAILURE: AtomicU8 = AtomicU8::new(0);
static GENERATION: AtomicU64 = AtomicU64::new(0);

pub fn status() -> &'static [u8] {
    if ONLINE.load(Ordering::Relaxed) { b"notes: IDE persistent" }
    else {
        match FAILURE.load(Ordering::Relaxed) {
            1 => b"IDE write failed",
            2 => b"IDE flush failed",
            3 => b"IDE readback failed",
            4 => b"IDE verify mismatch",
            _ => b"disk offline: writes off",
        }
    }
}

// Primary slave is reserved for notes. Secondary master belongs to volume.
// The guest has one CPU and no competing IDE controller driver.
fn put(port: u16, value: u8) {
    // SAFETY: this private driver uses only fixed legacy ATA registers.
    unsafe { Port::<u8>::new(port).write(value); }
}

fn status_byte(alt: u16) -> u8 {
    // SAFETY: read the channel alternate status register.
    unsafe { Port::<u8>::new(alt).read() }
}

fn settle(alt: u16) {
    for _ in 0..4 { let _ = status_byte(alt); }
}

fn wait(alt: u16, data: bool) -> Option<()> {
    // Disk flushes on a busy VM can outlast a tight 100k-poll loop.
    // Keep a finite ceiling even though timer IRQs are disabled here.
    for _ in 0..1_000_000 {
        let s = status_byte(alt);
        if s == 0 || s == 0xff { return None; }
        if s & 0x80 != 0 { core::hint::spin_loop(); continue; }
        if s & 0x21 != 0 { return None; }
        if (s & 8 != 0) == data && s & 0x40 != 0 { return Some(()); }
    }
    None
}

fn transfer(lba: u8, sector: &mut [u8; 512], write: bool) -> Option<()> {
    if lba > 2 || (write && (lba == 0 || !ONLINE.load(Ordering::Relaxed))) {
        return None;
    }
    pio(0, lba as usize, sector, write)
}

// Targets 0/1 = notes/shared. Targets 2/3 are independent 1 MiB
// partitions on the secondary slave. Reject cross-partition requests.
pub(super) fn pio(target: u8, lba: usize, sector: &mut [u8; 512], write: bool) -> Option<()> {
    if lba >= 2048 || (write && lba == 0) { return None; }
    if target > 3 || (target == 0 && lba > 2 && (!(8..536).contains(&lba) || !ONLINE.load(Ordering::Relaxed))) { return None; }
    if target != 0 && crate::native_fat::active() { return None; }
    ata(target, if target == 3 { 2048 + lba } else { lba }, sector, write)
}

// Dedicated recovery boot. No write path to the source or the output label.
pub(super) fn evidence(output: bool, lba: usize, sector: &mut [u8;512], write: bool) -> Option<()> {
    if !crate::native_fat::active() || lba >= 1<<28 || (write && (!output || lba == 0)) {
        return None;
    }
    ata(if output {2} else {1}, lba, sector, write)
}

fn ata(target:u8,lba:usize,sector:&mut [u8;512],write:bool)->Option<()> {
    let files = target != 0;
    let (base, alt) = if files { (0x170, 0x376) } else { (0x1f0, 0x3f6) };
    put(alt, 2); // polling, no IRQ
    put(base + 6, (if target == 1 { 0xe0 } else { 0xf0 }) | ((lba>>24) as u8 & 15));
    settle(alt);
    wait(alt, false)?;
    put(base + 2, 1);
    put(base + 3, lba as u8);
    put(base + 4, (lba >> 8) as u8);
    put(base + 5, (lba >> 16) as u8);
    put(base + 7, if write { 0x30 } else { 0x20 });
    settle(alt);
    wait(alt, true)?;
    let mut data = Port::<u16>::new(base);
    for pair in sector.chunks_exact_mut(2) {
        // SAFETY: DRQ set, exactly 256 words in one PIO sector.
        unsafe {
            if write { data.write(u16::from_le_bytes([pair[0], pair[1]])); }
            else { pair.copy_from_slice(&data.read().to_le_bytes()); }
        }
    }
    settle(alt);
    wait(alt, false)?;
    if write {
        put(base + 7, 0xe7); // FLUSH CACHE
        settle(alt);
        if wait(alt, false).is_none() {
            if !files { FAILURE.store(2, Ordering::Relaxed); }
            return None;
        }
    }
    Some(())
}

fn read(lba: u8) -> Option<[u8; 512]> {
    let mut buf = [0; 512];
    transfer(lba, &mut buf, false)?;
    Some(buf)
}

fn decode(block: &[u8; 512], lba: u8) -> Option<(u64, Slots)> {
    if &block[..8] != MAGIC || Sha256::digest(&block[..480])[..] != block[480..] {
        return None;
    }
    let generation = u64::from_le_bytes(block[8..16].try_into().ok()?);
    if generation == 0 || 1 + (generation % 2) as u8 != lba { return None; }
    let mut slots = [[0; 64]; 6];
    for (row, bytes) in slots.iter_mut().zip(block[16..400].chunks_exact(64)) {
        let n = bytes[0] as usize;
        if n > 63 || !bytes[1..1 + n].iter().all(|b| (32..=126).contains(b)) {
            return None;
        }
        row.copy_from_slice(bytes);
    }
    Some((generation, slots))
}

pub fn mount() -> Option<Slots> {
    let header = read(0)?;
    if &header[..16] != LABEL || header[16..].iter().any(|&b| b != 0) { return None; }
    let mut best = (0, [[0; 64]; 6]);
    let mut blank = true;
    for lba in 1..=2 {
        let block = read(lba)?;
        blank &= block.iter().all(|&b| b == 0);
        if let Some(candidate) = decode(&block, lba) {
            if candidate.0 > best.0 { best = candidate; }
        }
    }
    if !blank && best.0 == 0 { return None; }
    GENERATION.store(best.0, Ordering::Relaxed);
    ONLINE.store(true, Ordering::Relaxed);
    Some(best.1)
}

pub fn commit(slots: &Slots) -> Option<()> {
    if !ONLINE.load(Ordering::Relaxed) { return None; }
    let generation = GENERATION.load(Ordering::Relaxed).checked_add(1)?;
    let lba = 1 + (generation % 2) as u8;
    let mut block = [0u8; 512];
    block[..8].copy_from_slice(MAGIC);
    block[8..16].copy_from_slice(&generation.to_le_bytes());
    for (row, bytes) in slots.iter().zip(block[16..400].chunks_exact_mut(64)) {
        bytes.copy_from_slice(row);
    }
    let sum = Sha256::digest(&block[..480]);
    block[480..].copy_from_slice(&sum);
    // Never replay an uncertain write. Keep the older snapshot intact.
    let failure = if transfer(lba, &mut block, true).is_none() {
        FAILURE.load(Ordering::Relaxed).max(1)
    } else {
        match read(lba) {
            Some(actual) if actual == block => 0,
            Some(_) => 4,
            None => 3,
        }
    };
    if failure != 0 {
        FAILURE.store(failure, Ordering::Relaxed);
        ONLINE.store(false, Ordering::Relaxed);
        return None;
    }
    GENERATION.store(generation, Ordering::Relaxed);
    Some(())
}
