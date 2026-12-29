#![no_std]
//! Heap-free DevilTalk userspace ABI. Only byte slices cross the boundary.
pub mod math;

fn call(number: u64, ptr: u64, len: usize) -> u64 {
    let result;
    // SAFETY: int 0x80 preserves all registers except rax. No pointer
    // survives this call. The kernel validates the caller's mapped ranges.
    unsafe {
        core::arch::asm!("int 0x80", inout("rax") number => result,
            in("rdi") ptr, in("rsi") len, options(nostack));
    }
    result
}

pub fn print(msg: &[u8]) {
    for line in msg.chunks(21) {
        call(6, line.as_ptr() as u64, line.len());
    }
}

pub fn read(buf: &mut [u8; 64]) -> Option<&[u8]> {
    let n = call(8, buf.as_mut_ptr() as u64, buf.len());
    buf.get(..n as usize)
}

pub fn exit(code: u64) -> ! {
    call(7, code, 0);
    loop { core::hint::spin_loop(); }
}

pub fn note_read(slot: u8, buf: &mut [u8; 64]) -> Option<&[u8]> {
    buf[0] = slot;
    let n = call(9, buf.as_mut_ptr() as u64, buf.len());
    buf.get(..n as usize)
}

pub fn note_write(slot: u8, data: &[u8]) -> bool {
    if data.len() > 63 { return false; }
    let mut packet = [0u8; 64];
    packet[0] = slot;
    packet[1..1 + data.len()].copy_from_slice(data);
    call(10, packet.as_ptr() as u64, data.len() + 1) == 0
}

pub fn send(msg: &[u8]) -> bool {
    call(11, msg.as_ptr() as u64, msg.len()) == 0
}

pub fn receive(buf: &mut [u8; 64]) -> Option<&[u8]> {
    let n = call(12, buf.as_mut_ptr() as u64, buf.len());
    buf.get(..n as usize)
}

pub fn audit(buf: &mut [u8; 512]) -> Option<&[u8]> {
    let n = call(5, buf.as_mut_ptr() as u64, buf.len());
    if n > 32 { return None; }
    Some(&buf[..n as usize * 16])
}

/// The only file handle is implicit, scoped to this thread and read-only.
pub fn open_shared(path:&[u8])->bool {
    call(13,path.as_ptr() as u64,path.len())==0
}

pub fn read_shared(buf:&mut [u8;64])->Option<&[u8]> {
    let n=call(14,buf.as_mut_ptr() as u64,buf.len());
    buf.get(..n as usize)
}

pub fn close_shared() { call(15,0,0); }
