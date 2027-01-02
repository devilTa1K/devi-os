//! SOC workbench. Native history uses only the shared volume and operator home.
//! COM2 carries fixed actions and bounded display text, never paths or credentials.
use alloc::{format,string::String};
use core::sync::atomic::{AtomicBool,AtomicU32,Ordering::Relaxed};
#[cfg(feature="notes-disk")]
use crate::files;
use crate::{canvas::Canvas,shell,tree::Result,interrupts::ticks};
use spin::Mutex;
use x86_64::instructions::port::Port;

const UART:u16=0x2f8;
static ONLINE:AtomicBool=AtomicBool::new(false);
static BUSY:AtomicBool=AtomicBool::new(false);
static NEXT:AtomicU32=AtomicU32::new(1);
static DESK:Mutex<Desk>=Mutex::new(Desk::new());
const CYAN:u32=0x62eed3;
const TEXT:u32=0xf1f5fd;
const DIM:u32=0xa4b6cc;
const CARD:u32=0x203047;
const WARN:u32=0xff907d;

pub fn init(){
    let mut flag=[0;2];
    if crate::dpm::firmware(b"opt/deviltalk/dfir\0",&mut flag).is_none() || flag[0]!=b'1'{return;}
    // SAFETY: the launcher explicitly supplied a second 16550 UART.
    unsafe {
        for (off,value) in [(1,0),(3,128),(0,1),(1,0),(3,3),(2,7),(4,3)] {
            Port::<u8>::new(UART+off).write(value);
        }
    }
    ONLINE.store(true,Relaxed);
}
pub fn tick(){
    if BUSY.load(Relaxed){crate::mouse::request(crate::mouse::INPUT);}
}
pub fn clear(){
    BUSY.store(false,Relaxed);
    *DESK.lock()=Desk::new();
}
fn native()->bool {
    #[cfg(feature="notes-disk")]
    {crate::native_fat::active()}
    #[cfg(not(feature="notes-disk"))]
    {false}
}
struct Desk {
    #[cfg(feature="notes-disk")]
    fat:crate::native_fat::Recovery,
    text:String, incoming:String, tag:String, since:u64, host:bool,
    #[cfg(feature="notes-disk")]
    path:String,
    #[cfg(feature="notes-disk")]
    generation:u64,
    #[cfg(feature="notes-disk")]
    restored:String,
    confirm:usize, until:u64,
}
impl Desk {
    const fn new()->Self {
        Self{
            #[cfg(feature="notes-disk")]
            fat:crate::native_fat::Recovery::new(),
            text:String::new(),incoming:String::new(),tag:String::new(),since:0,host:false,
             #[cfg(feature="notes-disk")]
             path:String::new(),
             #[cfg(feature="notes-disk")]
             generation:0,
             #[cfg(feature="notes-disk")]
             restored:String::new(),
             confirm:99,until:0}
    }

    fn send(&mut self,op:u8)->Result<()> {
        if !ONLINE.load(Relaxed){return Err(b"No host source attached. Launch with -Dfir.");}
        let role=shell::case_role().ok_or(&b"Sign in first"[..])?;
        self.tag=format!("{:08x}",NEXT.fetch_add(1,Relaxed));
        let command=format!("DT{}{}{}\n",self.tag,role,op as char);
        // SAFETY: polled transmit on the dedicated COM2 port.
        unsafe {
            for b in command.bytes() {
                let mut ready=false;
                for _ in 0..10000 {
                    if Port::<u8>::new(UART+5).read()&32!=0 {ready=true;break;}
                }
                if !ready{return Err(b"Host channel unavailable");}
                Port::<u8>::new(UART).write(b);
            }
        }
        self.host=true;
        self.incoming.clear();
        self.since=ticks();
        self.text=String::from("Working on host   /   Check host terminal for any unlock prompt");
        BUSY.store(true,Relaxed);
        Ok(())
    }

    #[cfg(feature="notes-disk")]
    fn local(&mut self,button:usize)->Result<()> {
        use sha2::{Digest,Sha256};
        if !shell::operator_active(){return Err(b"Operator required");}
        files::inspect_shared(|s,gen|->Result<()>{
            if button==0 {
                self.host=false;
                self.restored.clear();
                self.path.clear();
                self.path=crate::volume::removed(s,gen)?;
                self.generation=gen;
                self.text=format!("Deleted file found|Shared volume   /   generation {} to {}|{}|Recover saves a new copy in operator home.|Verify compares that copy with the previous generation.",gen-1,gen,self.path);
                return Ok(());
            }
            if self.path.is_empty() || gen!=self.generation{return Err(b"Scan the shared disk again");}
            let read=|dst:&mut [u8]|crate::volume::deleted(s,gen,self.path.as_bytes(),dst);
            if button==4 {
                let name=format!("found-{}.bin",ticks());
                files::case_create(name.as_bytes(),|dst|{
                    let n=read(dst)?;
                    if !shell::operator_active(){return Err(b"Operator required");}
                    Ok(n)
                })?;
                crate::audit::record(crate::audit::SESSION,0,12);
                self.restored=name;
            }
            if self.restored.is_empty(){return Err(b"Recover a copy first");}
            let mut scratch=alloc::vec![0u8;crate::tree::LEGACY];
            let n=read(&mut scratch)?;
            let data=&scratch[..n];
            files::case_read(self.restored.as_bytes(),|copy|->Result<()>{
                if data!=copy{return Err(b"Recovered copy differs");}
                Ok(())
            })?;
            let mut hex=[0;64];
            crate::evidence::hex(&Sha256::digest(data),&mut hex);
            self.text=format!("Verified /{}|Shared history   /   generation {}|{}|{} bytes   /   {}|SHA-256|{}|Operator home   /   original disk unchanged",
                self.restored,gen-1,self.path,n,ascii(crate::evidence::identify(data)),ascii(&hex));
            if button==8 {
                let name=format!("dfir-{}.txt",ticks());
                let body=self.text.replace('|',"\n");
                files::case_create(name.as_bytes(),|dst|{
                    dst[..body.len()].copy_from_slice(body.as_bytes());
                    Ok(body.len())
                })?;
                self.text=format!("Saved /{}|{}",name,self.text);
            }
            Ok(())
        }).ok_or(&b"Shared disk offline"[..])?
    }
    #[cfg(not(feature="notes-disk"))]
    fn local(&mut self,_:usize)->Result<()>{Err(b"Shared disk required")}

    fn action(&mut self,b:usize)->Result<()> {
        if matches!(b,0|4|5) && !shell::operator_active(){return Err(b"Operator required");}
        if (b==4 || (!native() && matches!(b,5|7))) && (self.confirm!=b || ticks()>self.until) {
            self.confirm=b;
            self.until=ticks()+90;
            return Ok(());
        }
        self.confirm=99;
        #[cfg(feature="notes-disk")]
        if native(){
            self.text=self.fat.action(b)?;
            BUSY.store(self.fat.running(),Relaxed);
            return Ok(());
        }
        if b==0 || (!self.host && matches!(b,4|6|8)) {return self.local(b);}
        self.send(b" SPNRAVTH"[b])
    }
}

fn ascii(b:&[u8])->&str {core::str::from_utf8(b).unwrap_or("?")}

pub fn poll()->bool {
    if !BUSY.load(Relaxed){return false;}
    if !shell::signed_in(){clear();return true;}
    let mut d=DESK.lock();
    #[cfg(feature="notes-disk")]
    if native() {
        d.text=d.fat.advance().unwrap_or_else(|e|String::from(ascii(e)));
        BUSY.store(d.fat.running(),Relaxed);
        return true;
    }
    for _ in 0..768 {
        // SAFETY: read only bytes reported available on the configured COM2.
        let b=unsafe{
            if Port::<u8>::new(UART+5).read()&1==0 {break;}
            Port::<u8>::new(UART).read()
        };
        if b==10 {
            if d.incoming.starts_with(d.tag.as_str()) && d.incoming.as_bytes().get(8)==Some(&b'|'){
                d.text=String::from(&d.incoming[9..]);
                BUSY.store(false,Relaxed);
                return true;
            }
            d.incoming.clear();
        } else if (32..127).contains(&b) && d.incoming.len()<640 {
            d.incoming.push(b as char);
        }
    }
    if ticks().saturating_sub(d.since)>18*290 {
        d.text=String::from("No reply. Check host case directory before retrying.");
        BUSY.store(false,Relaxed);
        return true;
    }
    false
}

pub fn click(u:i32,v:i32)->bool {
    if !(24..914).contains(&u) || (u-24)%178>=168{return false;}
    let row=match v {426..=465=>0,482..=521=>1,_=>return false};
    let b=row*5+((u-24)/178) as usize;
    #[cfg(feature="notes-disk")]
    if native() && b==9 {
        let mut d=DESK.lock();
        if d.fat.running(){
            d.fat.cancel();
            BUSY.store(false,Relaxed);
            d.text=String::from("Stopped. Completed exhibits are preserved.");
        }
        return false;
    }
    if BUSY.load(Relaxed){return false;}
    if b==9{return true;}
    let mut desk=DESK.lock();
    if let Err(err)=desk.action(b){desk.text=String::from(ascii(err));desk.confirm=99;}
    false
}

pub fn draw(c:&mut Canvas,x:i32,y:i32){
    let d=DESK.lock();
    let busy=BUSY.load(Relaxed);
    c.text(x+28,y+111,b"FORENSICS   /   RECOVERY WORKBENCH",CYAN);
    let label:&[u8]=if busy{b"BUSY"}else if native(){b"NATIVE DFIR"}else if ONLINE.load(Relaxed){b"HOST LINK"}else{b"LOCAL"};
    c.text(x+769,y+111,label,DIM);
    c.round(x+24,y+147,890,255,10,CARD);
    c.fill(x+24,y+166,4,216,if busy{WARN}else{CYAN});
    let body=if native() && d.text.is_empty(){
        "FAT32   /   NTFS   /   ext4|Scan for deleted entries or carve PNGs from free space.|Previous and Next browse results. Toggle selects individual files.|Queue all selects every result. Recover twice confirms the batch.|Scan and Carve PNG reset pending selections.|Source snapshot is read only. Completed exhibits remain on disk."
    }else if d.text.is_empty(){
        "Select an evidence source|Guest scan   /   Find a file removed in the latest shared commit.|Host scan    /   Inspect the image selected at launch.|Evidence     /   Browse live files, hex, SHA-256 and PCAP details.||Use Timeline for audit events and Alerts for triage."
    }else{d.text.as_str()};
    for (i,s) in body.split('|').take(7).enumerate(){
        c.text(x+46,y+165+i as i32*33,&s.as_bytes()[..s.len().min(83)],
               match i {0=>CYAN,1|4|6=>DIM,_=>TEXT});
    }
    let names=if native(){["Scan","Carve PNG","Previous","Next","Recover","Toggle","Verify","Queue all","Clear","Stop"]}else{["Guest scan","Host scan","Previous","Next","Recover","Image disk","Verify","Transfer","Case report","Evidence"]};
    for (i,name) in names.iter().enumerate(){
        if name.is_empty(){continue;}
        let u=x+24+178*(i%5) as i32;
        let v=y+426+56*(i/5) as i32;
        let confirm=i==d.confirm && ticks()<=d.until;
        let label=if confirm {"Confirm"}else{*name};
        c.round(u,v,168,40,8,if confirm{WARN}else{CARD});
        c.text(u+84-label.len() as i32*5,v+11,label.as_bytes(),
               if confirm{0x080f1c}else if busy && !(native() && i==9){DIM}else{CYAN});
    }
}
