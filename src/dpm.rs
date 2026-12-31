//! Operator-only package service. The host supplies the trusted digest set via
//! QEMU firmware. Never accept a trust decision from a writable guest volume.
use crate::{files::{self,Store},shell::{out,operator_active},tree::Result,syscall::{CAP_INPUT,CAP_PRINT}};
use sha2::{Digest,Sha256};
use spin::Mutex;

const LIMIT:usize=16;
const PINS:usize=128;
const CAP:usize=16+32*PINS+LIMIT*(8192+4);
pub const PROCESS:u8=254;
static CATALOG:Mutex<Catalog>=Mutex::new(Catalog{
    data:[0;CAP], rows:[(0,0);LIMIT], count:0, end:0
});

struct Catalog {
    data:[u8;CAP], rows:[(usize,usize);LIMIT],count:usize,end:usize,
}

#[derive(Clone,Copy,PartialEq,Eq)]
pub struct Name([u8;16]);
impl Name {
    pub const EMPTY:Self=Self([0;16]);
    pub fn title(&self)->&[u8] {
        match self.bytes() {b"devil-code"=>b"Devil Code",b"devil-paint"=>b"Devil Paint",s=>s}
    }
    pub fn bytes(&self)->&[u8] {self.0.split(|&b|b==0).next().unwrap_or_default()}
    pub fn parse(s:&[u8])->Result<Self> {
        if s.is_empty() || s.len()>15 || !s[0].is_ascii_lowercase() ||
           !s.iter().all(|b|b.is_ascii_lowercase() || b.is_ascii_digit() || *b==b'-') ||
           crate::programs::find(s).is_some(){return Err(b"invalid app name");}
        let mut n=Self::EMPTY;
        n.0[..s.len()].copy_from_slice(s);
        Ok(n)
    }
    fn path(self)->([u8;20],usize) {
        let mut p=[0;20];
        let n=self.bytes().len();
        p[..n].copy_from_slice(self.bytes());
        p[n..n+5].copy_from_slice(b".dapp");
        (p,n+5)
    }
}
#[derive(Clone,Copy)]
pub struct Info {pub name:Name,pub version:u32,pub caps:u32}

fn word(s:&[u8])->u32 {u32::from_le_bytes([s[0],s[1],s[2],s[3]])}

fn header(data:&[u8])->Result<Info> {
    if !(96..=8192).contains(&data.len()) || &data[..8]!=b"DTDAPP01" {return Err(b"bad package header");}
    let name=Name(data[12..28].try_into().unwrap());
    if Name::parse(name.bytes())?!=name {return Err(b"invalid app name");}
    let version=word(&data[8..]);
    let caps=word(&data[28..]);
    if !(1..=9999).contains(&version) {return Err(b"bad app version");}
    if caps!=crate::syscall::CAP_DESKTOP && caps!=crate::syscall::CAP_GUI && caps!=CAP_PRINT && caps!=(CAP_PRINT|CAP_INPUT) {return Err(b"permission denied");}
    Ok(Info{name,version,caps})
}

impl Catalog {
    fn pinned(&self,digest:&[u8])->bool {
        self.end>=16 && self.data[16..self.end].chunks_exact(32).any(|h|h==digest)
    }
    fn verify(&self,data:&[u8])->Result<Info> {
        let info=header(data)?;
        if !self.pinned(&Sha256::digest(data)) {return Err(b"unapproved package");}
        crate::elf::parse(&data[32..]).map_err(|_|&b"invalid app ELF"[..])?;
        Ok(info)
    }
    fn init(&mut self,len:usize)->Result<()> {
        const BAD:&[u8]=b"invalid catalog";
        if len<16 || len>CAP || !matches!(&self.data[..8],b"DTCAT001"|b"DTCAT002") {return Err(BAD);}
        let pins=word(&self.data[8..]) as usize;
        let count=word(&self.data[12..]) as usize;
        if pins>PINS || count>LIMIT || 16+32*pins>len {return Err(BAD);}
        self.end=16+32*pins;
        let mut pos=self.end;
        for _ in 0..count {
            if pos+4>len {return Err(BAD);}
            let size=word(&self.data[pos..]) as usize;
            pos+=4;
            if size>8192 || size>len-pos {return Err(BAD);}
            // A rejected source must not disable unrelated installed apps.
            if let Ok(m)=self.verify(&self.data[pos..pos+size]) {
                if self.source(m.name).is_some(){return Err(BAD);}
                self.rows[self.count]=(pos,size);
                self.count+=1;
            }
            pos+=size;
        }
        if pos!=len {return Err(BAD);}
        Ok(())
    }
    fn items(&self)->impl Iterator<Item=(Info,&[u8])> {
        self.rows[..self.count].iter().filter_map(move |&(p,n)|{
            let raw=&self.data[p..p+n];
            Some((header(raw).ok()?,raw))
        })
    }
    fn source(&self,name:Name)->Option<(Info,&[u8])> {self.items().find(|(m,_)|m.name==name)}
    fn installed<'a>(&self,s:&'a Store,name:Name)->Result<Option<(Info,&'a [u8])>> {
        let (p,n)=name.path();
        let Some(i)=s.tree.child(0,&p[..n]) else {return Ok(None);};
        let node=s.tree.nodes[i];
        let data=&s.data[i][..node.size as usize];
        let info=header(data)?;
        if info.name!=name || !self.pinned(&node.digest){return Err(b"unapproved package");}
        Ok(Some((info,data)))
    }
}

// QEMU fw_cfg file directory: big-endian count, 64-byte entries.
// Read once on the bootstrap CPU, before interrupts or user code.
pub(crate) fn firmware(name:&[u8],dst:&mut [u8])->Option<usize> {
    use x86_64::instructions::port::Port;
    let select=|v:u16|unsafe{Port::<u16>::new(0x510).write(v)};
    let read=|buf:&mut [u8]|{
        let mut port=Port::<u8>::new(0x511);
        for byte in buf {*byte=unsafe{port.read()};}
    };
    let mut buf=[0u8;4];
    select(0); read(&mut buf);
    if &buf!=b"QEMU" {return None;}
    select(0x19);read(&mut buf);
    for _ in 0..u32::from_be_bytes(buf).min(512) {
        let mut row=[0u8;64];read(&mut row);
        if !row[8..].starts_with(name) {continue;}
        let len=u32::from_be_bytes(row[..4].try_into().ok()?) as usize;
        let key=u16::from_be_bytes([row[4],row[5]]);
        if !(0x20..0x4000).contains(&key) || len>dst.len(){return None;}
        select(key);read(&mut dst[..len]);
        return Some(len);
    }
    None
}

pub fn init(){
    let mut c=CATALOG.lock();
    if let Some(n)=firmware(b"opt/deviltalk/apps\0",&mut c.data) {
        if c.init(n).is_err(){c.count=0;c.end=0;}
    }
}

#[derive(Clone,Copy)]
pub struct Row {pub info:Info, pub installed:u32, pub available:u32}
pub fn synced()->bool{
    let c=CATALOG.lock();
    c.end!=0 && &c.data[..8]==b"DTCAT002"
}
pub fn browse(mut show:impl FnMut(Row))->Result<()> {
    let s=files::app_home()?;
    let c=CATALOG.lock();
    if c.end==0 {return Err(b"no trusted catalog");}
    for (info,_) in c.items() {
        let installed=match c.installed(&s,info.name) {
            Ok(Some((m,_)))=>m.version, Ok(None)=>0, Err(_)=>u32::MAX,
        };
        show(Row{info,installed,available:info.version});
    }
    for node in &s.tree.nodes[1..] {
        if node.parent!=0 || node.kind!=crate::tree::FILE {continue;}
        let Some(stem)=node.name().strip_suffix(b".dapp") else {continue;};
        let Ok(name)=Name::parse(stem) else {continue;};
        if c.source(name).is_none(){
            if let Ok(Some((info,_)))=c.installed(&s,name){
                show(Row{info,installed:info.version,available:0});
            }
        }
    }
    Ok(())
}

pub fn act(op:&[u8],name:Name)->Result<&'static [u8]> {
    let result=perform(op,name);
    match result {
        Ok(text)=>crate::notices::post(name,text,false),
        Err(text)=>crate::notices::post(name,text,true),
    }
    result
}
fn perform(op:&[u8],name:Name)->Result<&'static [u8]> {
    if !operator_active(){return Err(b"operator only: login");}
    let mut s=files::app_home()?;
    let c=CATALOG.lock();
    if c.end==0 {return Err(b"no trusted catalog");}
    if matches!(op,b"update"|b"remove") && crate::appwin::running(name){return Err(b"close app first");}
    let old=c.installed(&s,name)?;
    let (path,n)=name.path();
    let path=&path[..n];
    match op {
        b"install"|b"update"=>{
            let (new,raw)=c.source(name).ok_or(&b"not in catalog"[..])?;
            if let Some((current,_))=old {
                if op==b"install" {return Err(b"already installed");}
                if new.version<=current.version {return Err(b"already current");}
            } else if op==b"update" {return Err(b"not installed");}
            c.verify(raw)?;
            s.write_app(path,Some(raw))?;
            Ok(if op==b"install"{b"installed"}else{b"updated"})
        }
        b"remove"=>{
            if old.is_none(){return Err(b"not installed");}
            s.write_app(path,None)?;
            Ok(b"removed")
        }
        b"run"|b"verify"=>{
            let (_,raw)=old.ok_or(&b"not installed"[..])?;
            let info=c.verify(raw)?;
            if op==b"verify" {return Ok(b"verified");}
            crate::scheduler::admission()?;
            x86_64::instructions::interrupts::without_interrupts(||{
                if !operator_active(){return Err(&b"operator only: login"[..]);}
                if !crate::input::available(){return Err(&b"keyboard busy"[..]);}
                if info.caps & crate::syscall::CAP_GUI!=0 {
                    crate::appwin::launch(name,info.caps,&s,&raw[32..])?;
                    return Ok(&b"window opened"[..]);
                }
                crate::loader::load(&raw[32..],info.caps,PROCESS).map_err(|e|e.name())?;
                if info.caps & CAP_INPUT!=0 {
                    crate::input::set_foreground(crate::scheduler::last_thread_id());
                }
                crate::shell::clear_output();
                out(b"started in ring 3",crate::CYAN);
                Ok(&b"started"[..])
            })
        }
        _=>Err(b"unknown dpm command"),
    }
}

pub fn command(arg:&[u8]){
    let mut args=arg.split(|b|*b==32).filter(|v|!v.is_empty());
    let op=args.next().unwrap_or(b"");
    if matches!(op,b""|b"help"){
        out(b"dpm search [text] [offset]",crate::WHITE);
        out(b"dpm list [offset]",crate::WHITE);
        out(b"dpm install|update|run APP",crate::WHITE);
        out(b"dpm verify|remove APP",crate::WHITE);
        return;
    }
    let first=args.next().unwrap_or_default();
    if matches!(op,b"list"|b"search"){
        let (pattern,offset)=if op==b"list"{(&b""[..],first)}else{(first,args.next().unwrap_or_default())};
        let skip=if offset.is_empty(){0}else{
            let Some(k)=core::str::from_utf8(offset).ok().and_then(|v|v.parse::<usize>().ok()) else{
                out(b"invalid offset",crate::RED);return;
            };k
        };
        let mut seen=0;
        let result=browse(|r|{
            if op==b"list" && (r.installed==0 || r.installed==u32::MAX){return;}
            let name=r.info.name.bytes();
            if !pattern.is_empty() && !name.windows(pattern.len()).any(|s|s==pattern){return;}
            seen+=1;
            if seen<=skip || seen-skip>4{return;}
            let v=if op==b"list"{r.installed}else{r.info.version};
            let mut line=crate::shell::label_num(b"v",v as u64);
            line[7..7+name.len()].copy_from_slice(name);
            line[24]=match r.installed {0=>b' ',u32::MAX=>b'!',_=>b'*'};
            out(&line,crate::CYAN);
        });
        if let Err(e)=result {out(e,crate::RED);}
        else if seen<=skip {out(b"no matching packages",crate::GRAY);}
        return;
    }
    if args.next().is_some() || first.is_empty(){out(b"use dpm help",crate::GRAY);return;}
    match Name::parse(first).and_then(|n|act(op,n)){
        Ok(msg) if op!=b"run"=>out(msg,crate::CYAN),
        Ok(_)=>{}
        Err(e)=>out(e,crate::RED),
    }
}

/// A small, uncached Start menu snapshot. Never expose private names to guests.
pub fn shortcuts()->[Name;8] {
    let mut names=[Name::EMPTY;8];
    let mut i=0;
    let _=browse(|row|{
        if i<names.len() && row.installed>0 && row.installed!=u32::MAX {
            names[i]=row.info.name;
            i+=1;
        }
    });
    names
}
