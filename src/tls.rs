//! Private to the single WAN worker. The native engine has no callbacks into Rust.
use smoltcp::socket::tcp;
use core::{arch::x86_64::{__cpuid,_rdrand64_step},sync::atomic::{AtomicBool,Ordering}};
type Result<T> = core::result::Result<T,&'static [u8]>;
const BAD:&[u8]=b"TLS handshake failed";
const IO:&[u8]=b"TLS transport error";
const CLOSED:u32=1;
const SEND:u32=2;
const RECV:u32=4;
const WRITE:u32=8;
const READ:u32=16;
extern "C" {
    fn dt_root(p:*const u8,n:usize);
    fn dt_start(host:*const u8,len:usize,seed:*const u8,day:u32,second:u32)->i32;
    fn dt_state()->u32;
    fn dt_error()->i32;
    fn dt_buf(kind:u32,len:*mut usize)->*mut u8;
    fn dt_ack(kind:u32,n:usize);
    fn dt_reset();
}

// Firmware is a host trust boundary like the DPM approval list. The test
// runner supplies a disposable CA here. No test certificate is compiled in.
pub fn init(){
    static mut ROOTS:[u8;524288]=[0;524288];
    // SAFETY: only the bootstrap CPU, before the first task or interrupt.
    let buf=unsafe{&mut *core::ptr::addr_of_mut!(ROOTS)};
    let Some(n)=crate::dpm::firmware(b"opt/deviltalk/roots\0",buf) else{return;};
    let Some(mut data)=buf[..n].strip_prefix(b"DTCA0001") else{return;};
    while data.len()>=2 {
        let len=u16::from_le_bytes([data[0],data[1]]) as usize;
        if len==0 || len>8192 || len>data.len()-2 {return;}
        // Decoder copies distinguished names and public keys before returning.
        unsafe {dt_root(data[2..].as_ptr(),len);}
        data=&data[2+len..];
    }
}

static IN_USE:AtomicBool=AtomicBool::new(false);
pub struct Session {sent:usize}
impl Drop for Session{
    fn drop(&mut self){
        unsafe{dt_reset();}
        IN_USE.store(false,Ordering::Release);
    }
}
impl Session{
    pub fn new(host:&str)->Result<Self>{
        if host.parse::<core::net::Ipv4Addr>().is_ok() || host.is_empty() || host.len()>253 ||
            !host.bytes().all(|b|b.is_ascii_alphanumeric() || b".-".contains(&b)){return Err(b"TLS requires DNS name");}
        let (date,second)=(0..8).find_map(|_|crate::calendar::rtc_seconds()).ok_or(&b"RTC unavailable"[..])?;
        let mut days=730485; // 0000-01-01 through 2000-01-01, Gregorian
        for y in 2000..date.year{days+=337+crate::calendar::days(y,2);}
        for m in 1..date.month {days+=crate::calendar::days(date.year,m);}
        days+=date.day-1;
        let mut seed=[0u64;4];
        // No clock, MAC address or predictable fallback for TLS entropy.
        if unsafe{__cpuid(1)}.ecx & (1<<30)==0{return Err(b"TLS needs RDRAND");}
        for word in &mut seed {
            if !(0..16).any(|_|unsafe{_rdrand64_step(word)}==1){return Err(b"TLS entropy unavailable");}
        }
        if IN_USE.swap(true,Ordering::Acquire){return Err(b"TLS busy");}
        let session=Self{sent:0};
        // C copies the DNS name and consumes all 32 seed bytes synchronously.
        let ok=unsafe{dt_start(host.as_ptr(),host.len(),seed.as_ptr().cast(),days,date.hour*3600+date.minute*60+second)};
        for word in &mut seed {unsafe{core::ptr::write_volatile(word,0)}}
        if ok==0{return Err(b"TLS roots unavailable");}
        Ok(session)
    }

    // Drive each ready operation with bounded work, never holding a pointer
    // across a state transition, socket poll, context yield or await.
    pub fn step(&mut self,sock:&mut tcp::Socket<'_>,request:&[u8],reply:&mut [u8],used:&mut usize)->Result<bool>{
        for _ in 0..48 {
            let state=unsafe{dt_state()};
            if state&CLOSED!=0 {
                return match unsafe{dt_error()} {
                    0=>Ok(true),32..=63=>Err(b"TLS certificate rejected"),_=>Err(BAD)
                };
            }
            let kind=if state&READ!=0 {READ}
                else if state&SEND!=0 && sock.can_send(){SEND}
                else if state&WRITE!=0 && self.sent<request.len(){WRITE}
                else if state&RECV!=0 && sock.can_recv(){RECV}
                else {break};
            let mut len=0;
            let ptr=unsafe{dt_buf(kind,&mut len)};
            if ptr.is_null() || len==0 || len>65536 {return Err(BAD);}
            // The exclusive engine lease and state flags above guarantee
            // the exact record span, valid until the corresponding ack.
            let buf=unsafe{core::slice::from_raw_parts_mut(ptr,len)};
            let n=match kind {
                SEND=>sock.send_slice(buf).map_err(|_|IO)?,
                RECV=>sock.recv_slice(buf).map_err(|_|IO)?,
                WRITE=>{
                    let n=len.min(request.len()-self.sent);
                    buf[..n].copy_from_slice(&request[self.sent..self.sent+n]);
                    self.sent+=n;
                    n
                }
                _=>{
                    let n=len.min(reply.len()-*used);
                    reply[*used..*used+n].copy_from_slice(&buf[..n]);
                    *used+=n;
                    n
                }
            };
            if n==0 {break;}
            unsafe{dt_ack(kind,n);}
            if *used==reply.len(){break;}
        }
        Ok(false)
    }
}
