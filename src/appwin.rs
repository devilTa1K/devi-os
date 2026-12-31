//! DPM window service. Only the desktop executor touches disk or draws.
//! A preempting syscall never spins on a lock owned by that executor.
use crate::{canvas::Canvas, dpm::Name, files::Store, scheduler, windows::{APP,Windows}};
use spin::Mutex;
use x86_64::instructions::interrupts;

const FRAME:usize=18432;
const DOCUMENT:usize=8000;
const MAGIC:&[u8;8]=b"DTWIN001";
const ERR:u64=u64::MAX;
static SLOTS:[Mutex<Slot>;4]=[const { Mutex::new(Slot::EMPTY) };4];

struct Slot {
    mode:u64, packet:[u8;8024], size:usize, desktop:bool,
    owner:usize, name:Name, show:bool,
    events:[u64;64], count:usize,
    frame:[u8;FRAME], used:usize,
    doc:[u8;DOCUMENT+8], len:usize, save:Option<u64>,
}

impl Slot {
    const EMPTY:Self=Self{
        mode:0,packet:[0;8024],size:0,desktop:false,
        owner:0,name:Name::EMPTY,show:false,events:[0;64],count:0,
        frame:[0;FRAME],used:0,doc:[0;DOCUMENT+8],len:0,save:None,
    };
    fn path(&self)->([u8;19],usize){
        let n=self.name.bytes().len();
        let mut p=[0;19];
        p[..n].copy_from_slice(self.name.bytes());
        p[n..n+4].copy_from_slice(b".gui");
        (p,n+4)
    }
    fn clear(&mut self){
        self.mode=0;self.packet.fill(0);self.desktop=false;
        self.owner=0;
        self.name=Name::EMPTY;
        self.count=0;
        self.used=0;
        self.len=0;
        self.save=None;
        self.show=false;
        self.doc.fill(0);
        self.frame.fill(0);
        self.events.fill(0);
    }
    fn load(&mut self,s:&Store)->bool{
        let (path,n)=self.path();
        self.len=0;
        let Some(i)=s.tree.child(0,&path[..n]) else {return true};
        let node=s.tree.nodes[i];
        let size=node.size as usize;
        if node.kind!=crate::tree::FILE || !(8..=DOCUMENT+8).contains(&size)
            || &s.data[i][..8]!=MAGIC {return false;}
        self.doc[..size].copy_from_slice(&s.data[i][..size]);
        self.len=size-8;
        true
    }
}

pub fn running(name:Name)->bool{
    SLOTS.iter().any(|slot|{
        let a=slot.lock();
        a.owner!=0 && a.name==name && !scheduler::is_reaped(a.owner)
    })
}

pub fn launch(name:Name,caps:u32,s:&Store,elf:&[u8])->crate::tree::Result<()> {
    if !crate::video::active(){return Err(b"open desk or store first");}
    if running(name){
        for slot in &SLOTS {
            let mut a=slot.lock();
            if a.name==name {a.show=true;}
        }
        crate::mouse::redraw();
        return Ok(());
    }
    for slot in &SLOTS {
        let mut a=slot.lock();
        if a.owner!=0 && !scheduler::is_reaped(a.owner){continue;}
        a.clear();
        a.name=name;
        a.desktop=caps==crate::syscall::CAP_DESKTOP;
        if !a.load(s){a.clear();return Err(b"invalid .gui document");}
        if let Err(e)=crate::loader::load(elf,caps,crate::dpm::PROCESS){
            a.clear();
            return Err(e.name());
        }
        a.owner=scheduler::last_thread_id();
        a.show=true;
        crate::mouse::redraw();
        return Ok(());
    }
    Err(b"close an app first")
}

struct Clipboard { text:[u8;2048], len:usize }
static CLIP:Mutex<Clipboard>=Mutex::new(Clipboard{text:[0;2048],len:0});
pub fn copy(text:&[u8])->bool{
    if !crate::shell::operator_active() || text.len()>2048 || !text.iter().all(|&c|c==10 || (32..127).contains(&c)){return false;}
    let mut clip=CLIP.lock();
    clip.text.fill(0);
    clip.text[..text.len()].copy_from_slice(text);
    clip.len=text.len();
    true
}
pub fn paste(text:&mut [u8])->usize{
    if !crate::shell::operator_active(){return 0;}
    let clip=CLIP.lock();
    if clip.len>text.len(){return 0;}
    text[..clip.len].copy_from_slice(&clip.text[..clip.len]);
    clip.len
}
fn logout_clip(){let mut c=CLIP.lock(); if c.len!=0 {c.len=0;c.text.fill(0);}}
pub fn logout(){
    crate::notices::clear();
    logout_clip();
    for slot in &SLOTS {
        let mut a=slot.lock();
        if a.owner!=0 {scheduler::kill_thread(a.owner);a.clear();}
    }
    crate::mouse::redraw();
}

pub fn service(w:&mut Windows)->bool{
    if !crate::shell::operator_active(){logout_clip();}
    let mut changed=false;
    for (i,slot) in SLOTS.iter().enumerate(){
        let mut a=slot.lock();
        let id=APP+i;
        if a.owner!=0 && !crate::shell::operator_active(){scheduler::kill_thread(a.owner);a.clear();}
        if a.owner!=0 && scheduler::is_reaped(a.owner){a.clear();}
        if a.owner==0 {
            changed|=w.items[id].open;
            w.items[id].open=false;
        } else if a.show {
            w.raise(id);
            changed=true;
            a.show=false;
        }
        if a.save==Some(0){
            if a.mode>=9 {
                let len=a.size;
                let n=if w.focus()!=Some(id) || crate::shell::auth_prompt(){ERR}
                    else if a.mode==9 {if copy(&a.packet[..len]){len as u64}else{ERR}}
                    else {paste(&mut a.packet[..len]) as u64};
                a.save=Some(n);
                continue;
            }
            if a.mode>=3 {
                let (mode,name,len)=(a.mode,a.name,a.size);
                let result=crate::files::transfer(mode,name.bytes(),&mut a.packet,len);
                if matches!(mode,5|6) && result!=Err(&b"exists"[..]){
                    crate::notices::post(name,if result.is_ok(){b"Shared file saved"}else{b"Shared save failed"},result.is_err());
                }
                a.save=Some(match result {Ok(n)=>1+n as u64,Err(b"exists")=>ERR-1,Err(_)=>ERR});
                continue;
            }
            let (p,n)=a.path();
            let result=crate::files::app_home().and_then(|mut s|{
                if let Some(i)=s.tree.child(0,&p[..n]){
                    if s.tree.nodes[i].size<8 || &s.data[i][..8]!=MAGIC{return Err(&b"name in use"[..]);}
                }
                s.write_app(&p[..n],Some(&a.doc[..8+a.len]))
            });
            crate::notices::post(a.name,if result.is_ok(){b"Document saved"}else{b"Save failed"},result.is_err());
            a.save=Some(if result.is_ok(){1}else{ERR});
        }
    }
    changed
}

pub fn name(id:usize)->Name {SLOTS[id-APP].lock().name}

pub fn send(id:usize,event:u64){
    let mut a=SLOTS[id-APP].lock();
    if a.owner==0 || !crate::shell::operator_active(){return;}
    let n=a.count;
    let kind=event as u8;
    if kind==3 && n>0 && a.events[n-1] as u8==3 {
        a.events[n-1]=event;
    } else if n<a.events.len() {
        a.events[n]=event;
        a.count+=1;
    } else if kind==4 || kind==5 {a.events[n-1]=event;}
}

// Called with IRQs off. No user address survives a wait without validation.
pub fn call(ptr:u64,op:u64)->u64{
    let tid=scheduler::current_id();
    if tid==0 {return ERR;}
    let mut waiting=false;
    loop {
        if !crate::shell::operator_active(){return ERR;}
        let mut busy=false;
        for slot in &SLOTS {
            let Some(mut a)=slot.try_lock() else {busy=true;continue;};
            if a.owner!=tid {continue;}
            busy=true;
            if waiting {
                match a.save {
                    Some(0)=>break,
                    _=>{
                        let result=a.save.take().unwrap_or(ERR);
                        if a.mode==10 && result>0 && result<=2048 {
                            if !scheduler::user_range_ok(ptr,result,true){return ERR;}
                            crate::memory::with_user_access(||unsafe{
                                core::ptr::copy_nonoverlapping(a.packet.as_ptr(),ptr as *mut u8,result as usize);
                            });
                        }
                        if matches!(a.mode,3|4|8) && result<=8001 {
                            if !scheduler::user_range_ok(ptr,8024,true){return ERR;}
                            // The current address space was rechecked after the wait.
                            crate::memory::with_user_access(||unsafe{
                                core::ptr::copy_nonoverlapping(a.packet.as_ptr().add(24),(ptr as *mut u8).add(24),result as usize-1);
                            });
                        }
                        return result;
                    }
                }
            }
            if op==0 {
                if a.count==0 {break;}
                let e=a.events[0];
                let n=a.count;
                a.events.copy_within(1..n,0);
                a.count-=1;
                return e;
            }
            let n=(op&65535) as usize;
            let mode=op>>16;
            if (3..=10).contains(&mode) {
                let (cap,count)=if mode>=9 {(n, n)}else{(8024,24+n)};
                if !a.desktop || n>8000 || (mode>=9 && n>2048) ||
                    !scheduler::user_range_ok(ptr,cap as u64,mode!=9){return ERR;}
                crate::memory::with_user_access(||unsafe{
                    core::ptr::copy_nonoverlapping(ptr as *const u8,a.packet.as_mut_ptr(),count);
                });
                a.mode=mode;
                a.size=n;
                a.save=Some(0);
                waiting=true;
                crate::mouse::redraw();
                break;
            }
            if mode>2 || n==0 || n>(if mode==0 {FRAME}else{DOCUMENT})
                || !scheduler::user_range_ok(ptr,n as u64,mode==2) {return ERR;}
            // SAFETY: one checked range in this process, no context switch
            // or allocation while SMAP is temporarily lifted.
            if mode==2 {
                if a.len>n {return ERR;}
                crate::memory::with_user_access(||unsafe{
                    core::ptr::copy_nonoverlapping(a.doc.as_ptr().add(8),ptr as *mut u8,a.len);
                });
                return a.len as u64;
            }
            let dst=if mode==0 {a.frame.as_mut_ptr()}else{a.doc[8..].as_mut_ptr()};
            crate::memory::with_user_access(||unsafe{
                core::ptr::copy_nonoverlapping(ptr as *const u8,dst,n);
            });
            if mode==0 {
                a.used=n;
                crate::mouse::redraw();
                return 1;
            }
            a.mode=1;
            a.doc[..8].copy_from_slice(MAGIC);
            a.len=n;
            a.save=Some(0);
            waiting=true;
            crate::mouse::redraw();
            break;
        }
        if !busy {return ERR;}
        interrupts::enable_and_hlt();
        interrupts::disable();
    }
}

pub fn draw(c:&mut Canvas,id:usize,x:i32,y:i32){
    if !crate::shell::operator_active(){return;}
    let a=SLOTS[id-APP].lock();
    let mut buf=&a.frame[..a.used];
    let mut budget=720*468*4;
    while buf.len()>=12 {
        let field=|i:usize|u16::from_le_bytes([buf[i],buf[i+1]]) as i32;
        let (u,v,w,h)=(field(0),field(2),field(4),field(6));
        let color=u32::from_le_bytes(buf[8..12].try_into().unwrap());
        let scale=(color>>24) as i32;
        buf=&buf[12..];
        if w==0 {break;}
        let (dw,dh)=if h==0 {(w*10,18)}else{(w*scale.max(1),h*scale.max(1))};
        if u+dw>720 || v+dh>468 || dw*dh>budget {break;}
        budget-=dw*dh;
        if h==0 {
            if buf.len()<w as usize {break;}
            c.text(x+u,y+v,&buf[..w as usize],color&0xffffff);
            buf=&buf[w as usize..];
        } else if scale==0 {
            c.fill(x+u,y+v,w,h,color);
        } else {
            let size=32+(w*h) as usize;
            if buf.len()<size {break;}
            for (j,row) in buf[32..size].chunks_exact(w as usize).enumerate(){
                let mut left=0;
                while left<row.len(){
                    let mut end=left+1;
                    while end<row.len() && row[end]==row[left]{end+=1;}
                    let k=(row[left]&7) as usize*4;
                    let rgb=u32::from_le_bytes(buf[k..k+4].try_into().unwrap())&0xffffff;
                    c.fill(x+u+left as i32*scale,y+v+j as i32*scale,(end-left) as i32*scale,scale,rgb);
                    left=end;
                }
            }
            buf=&buf[size..];
        }
    }
}
