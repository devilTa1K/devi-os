//! Intel ICH AC'97 output on QEMU pc. One hardware descriptor per reserved
//! page, no contiguous allocation requirement, no audio IRQs or user DMA.
use crate::{memory::BootInfoFrameAllocator,media_format::Clip};
use core::sync::atomic::{AtomicU64,Ordering,fence};
use x86_64::{instructions::port::Port,structures::paging::FrameAllocator,VirtAddr};

const BLOCK:usize=1024;
pub struct Output{
    bus:u16,table:u32,physical:[u32;32],map:usize,
    origin:usize,queued:usize,consumed:usize,last:usize,
}
impl Output{
    pub const EMPTY:Self=Self{bus:0,table:0,physical:[0;32],map:0,origin:0,queued:0,consumed:0,last:0};
    pub fn available(&self)->bool{self.bus!=0}
    pub fn prepare(&mut self,offset:VirtAddr,frames:&mut BootInfoFrameAllocator)->Option<()>{
        // SAFETY: boot CPU before interrupts. Only the recognized, firmware-
        // assigned I/O BARs are enabled, after reserving all DMA pages.
        unsafe{
            let mut addr=Port::<u32>::new(0xcf8);
            let mut data=Port::<u32>::new(0xcfc);
            let pci=(0u32..32).map(|i|0x80000000u32|(i<<11)).find(|&id|{
                addr.write(id);
                data.read()==0x2415_8086
            })?;
            let mut bar=|reg| {
                addr.write(pci+reg);
                let value=data.read();
                let base=value & !3;
                (value&1!=0 && (0x1000..=0xff00).contains(&base)).then_some(base as u16)
            };
            let mixer=bar(0x10u32)?;
            let bus=bar(0x14u32)?;
            let mut page=||u32::try_from(frames.allocate_frame()?.start_address().as_u64()).ok();
            self.table=page()?;
            for p in &mut self.physical {*p=page()?;}
            self.map=offset.as_u64() as usize;
            self.bus=bus;
            addr.write(pci+4);
            Port::<u16>::new(0xcfc).write((data.read() as u16)|5);
            Port::<u32>::new(bus+0x2c).write(2);
            self.stop();
            Port::<u16>::new(mixer).write(0);
            Port::<u16>::new(mixer+2).write(0);
            Port::<u16>::new(mixer+0x18).write(0x0808);
            Port::<u16>::new(mixer+0x2c).write(48000);
        }
        Some(())
    }
    pub fn stop(&mut self){
        if !self.available(){return;}
        // SAFETY: initialized PCM-out control and status ports only.
        unsafe{
            let mut control=Port::<u8>::new(self.bus+0x1b);
            control.write(0);
            control.write(2);
            for _ in 0..1000 {
                if control.read()&2==0 {
                    Port::<u16>::new(self.bus+0x16).write(0x1c);
                    return;
                }
            }
        }
        self.bus=0;
    }
    pub fn start(&mut self,pos:usize,clip:&Clip,bytes:&[u8],volume:u8){
        self.stop();
        if !self.available() || pos>=clip.duration(){return;}
        self.origin=pos;self.queued=0;self.consumed=0;self.last=pos;
        // SAFETY: dedicated descriptor table populated before setting RUN.
        unsafe{Port::<u32>::new(self.bus+0x10).write(self.table);}
        self.fill(clip,bytes,volume);
        unsafe{Port::<u8>::new(self.bus+0x1b).write(1);}
    }
    fn fill(&mut self,clip:&Clip,bytes:&[u8],volume:u8){
        let initial=self.queued;
        while self.queued<self.consumed+30 {
            let pos=self.origin+self.queued*BLOCK;
            if pos>=clip.duration(){break;}
            let n=BLOCK.min(clip.duration()-pos);
            let slot=self.queued%32;
            let phys=self.physical[slot];
            // SAFETY: slot is past LVI, outside the live range, and is not
            // published again until its PCM and descriptor writes complete.
            unsafe{
                let dst=(self.map+phys as usize) as *mut i16;
                for j in 0..n {
                    let [l,r]=clip.stereo(bytes,pos+j);
                    dst.add(j*2).write_volatile((l as i32*volume as i32/100) as i16);
                    dst.add(j*2+1).write_volatile((r as i32*volume as i32/100) as i16);
                }
                let desc=(self.map+self.table as usize+8*slot) as *mut u32;
                desc.write_volatile(phys);
                desc.add(1).write_volatile((2*n) as u32);
            }
            self.queued+=1;
        }
        if self.queued!=initial {
            fence(Ordering::Release);
            unsafe{Port::<u8>::new(self.bus+0x15).write(((self.queued-1)%32) as u8);}
        }
    }
    pub fn position(&mut self,clip:&Clip,bytes:&[u8],volume:u8)->usize{
        // Snapshot the current index and remaining sample words. At most 30
        // descriptors are live so the modulo-32 distance is unambiguous.
        let (idx,left,halted)=unsafe{
            let mut port=Port::<u8>::new(self.bus+0x14);
            let i=port.read() as usize;
            let remaining=Port::<u16>::new(self.bus+0x18).read() as usize/2;
            let halted=Port::<u16>::new(self.bus+0x16).read()&1!=0;
            if port.read() as usize!=i{return self.last;}
            (i,remaining,halted)
        };
        let current=self.consumed+(idx+32-self.consumed%32)%32;
        if current>=self.queued{return self.last;}
        self.consumed=current;
        let limit=(self.origin+(current+1)*BLOCK).min(clip.duration());
        self.last=self.last.max(limit.saturating_sub(if halted{0}else{left}));
        self.fill(clip,bytes,volume);
        self.last
    }
}

// Channel 2 is independent of the scheduler's channel 0. A fixed short
// equipment-check pulse has a hard cutoff even if the UI is busy.
static UNTIL:AtomicU64=AtomicU64::new(0);
pub fn beep(){
    x86_64::instructions::interrupts::without_interrupts(||unsafe{
        Port::<u8>::new(0x43).write(0xb6);
        let mut divisor=Port::<u8>::new(0x42);
        divisor.write(0x00);divisor.write(0x08);
        let mut gate=Port::<u8>::new(0x61);
        let prev=gate.read();gate.write(prev|3);
        UNTIL.store(crate::interrupts::ticks()+3,Ordering::Relaxed);
    });
}
pub fn tick(now:u64){
    let end=UNTIL.load(Ordering::Relaxed);
    if end!=0 && now>=end {
        unsafe{let mut gate=Port::<u8>::new(0x61);let prev=gate.read();gate.write(prev&!3);}
        UNTIL.store(0,Ordering::Relaxed);
    }
}
