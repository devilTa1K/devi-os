//! Security storage on the labeled notes disk. Only the executor writes;
//! an IRQ can wake the worker but never performs disk I/O.
use crate::{audit,detection::Board,tree::Result,shell};
use core::sync::atomic::{AtomicBool,AtomicU64,Ordering::Relaxed};
use futures_util::task::AtomicWaker;
use sha2::{Digest,Sha256};
type Sector=[u8;512];
static READY:AtomicBool=AtomicBool::new(false);
static LAST:AtomicU64=AtomicU64::new(0);
static GEN:AtomicU64=AtomicU64::new(0);
static WAKE:AtomicWaker=AtomicWaker::new();
static WORK:AtomicBool=AtomicBool::new(false);
const IO:&[u8]=b"SOC disk unavailable";
const DB:&[u8]=b"DTSOC053";
const HOLD:&[u8]=b"DTQFILE1";
const FREE:&[u8]=b"DTQFREE1";
const PREP:&[u8]=b"DTQPREP1";

fn io(lba:usize,b:&mut Sector,write:bool)->Result<()> {
    if !(8..536).contains(&lba){return Err(IO);}
    #[cfg(feature="notes-disk")]
    return x86_64::instructions::interrupts::without_interrupts(||
        crate::disk::pio(0,lba,b,write).ok_or(IO));
    #[cfg(not(feature="notes-disk"))]
    {let _=(b,write);Err(IO)}
}
fn read(lba:usize)->Result<Sector>{
    let mut b=[0;512];io(lba,&mut b,false)?;Ok(b)
}
fn write(lba:usize,mut b:Sector)->Result<()>{
    io(lba,&mut b,true)?;
    if read(lba)?!=b{return Err(b"Readback failure");}
    Ok(())
}
fn seal(b:&mut Sector){
    let h=Sha256::digest(&b[..480]);b[480..].copy_from_slice(&h);
}
fn valid(b:&Sector)->bool {Sha256::digest(&b[..480])[..]==b[480..]}
fn marker(tag:&[u8])->Sector{
    let mut h=[0;512];h[..8].copy_from_slice(tag);seal(&mut h);h
}
fn database()->Result<()> {
    let mut best=None;
    let mut gen=0;
    let mut damaged=false;
    for bank in 0..2 {
        let base=8+bank*3;
        let h=read(base)?;
        if h==[0;512] {
            if read(base+1)?!=[0;512] || read(base+2)?!=[0;512] {return Err(IO);}
            continue;
        }
        if h==marker(b"DTSOCPRE"){continue;}
        if &h[..8]!=DB {return Err(IO);}
        let n=u64::from_le_bytes(h[8..16].try_into().unwrap());
        let mut page=[0;1024];
        page[..512].copy_from_slice(&read(base+1)?);
        page[512..].copy_from_slice(&read(base+2)?);
        if valid(&h) && n!=0 && n%2==bank as u64 && Sha256::digest(&page[..])[..]==h[16..48] {
            if let Some(board)=Board::decode(&page){
                if n>gen {gen=n;best=Some(board);}
                continue;
            }
        }
        damaged=true;
    }
    if let Some(board)=best {audit::board(|b|*b=board);}
    else if damaged {return Err(IO);}
    GEN.store(gen,Relaxed);
    READY.store(true,Relaxed);
    sync()
}
pub fn mount(){let _=database();}
pub fn status()->&'static str {
    if !READY.load(Relaxed) {"RAM only"}
    else if audit::board(|b|b.revision)!=LAST.load(Relaxed) {"Pending"}
    else {"Saved"}
}
fn flush()->Result<()> {
    if audit::board(|b|b.revision)==LAST.load(Relaxed) {return Ok(());}
    let mut page=[0;1024];
    let rev=audit::board(|b|{b.encode(&mut page);b.revision});
    let gen=GEN.load(Relaxed).checked_add(1).ok_or(IO)?;
    let base=8+3*(gen%2) as usize;
    let mut head=marker(DB);
    head[8..16].copy_from_slice(&gen.to_le_bytes());
    head[16..48].copy_from_slice(&Sha256::digest(&page[..]));
    seal(&mut head);
    if read(base)?==[0;512] {write(base,marker(b"DTSOCPRE"))?;}
    for (i,chunk) in page.chunks_exact(512).enumerate(){write(base+1+i,chunk.try_into().unwrap())?;}
    write(base,head)?;
    LAST.store(rev,Relaxed);GEN.store(gen,Relaxed);
    Ok(())
}
pub fn sync()->Result<()> {
    if !READY.load(Relaxed){return Err(IO);}
    let result=flush();
    if result.is_err(){READY.store(false,Relaxed);}
    result
}
pub fn wake(){WORK.store(true,Relaxed);WAKE.wake();}
pub async fn writer(){
    core::future::poll_fn(|cx|{
        if WORK.swap(false,Relaxed){let _=sync();}
        WAKE.register(cx.waker());
        if WORK.load(Relaxed){WAKE.wake();}
        core::task::Poll::<()>::Pending
    }).await
}

// Slots 1..8. Never remove a source before the sealed header and all
// payload sectors have been flushed and verified. No automatic replay.
fn base(slot:usize)->Result<usize>{
    if !(1..=8).contains(&slot){return Err(b"Use slot 1 to 8");}
    Ok(16+65*(slot-1))
}
fn header(slot:usize)->Result<Sector>{
    let h=read(base(slot)?)?;
    if h==[0;512] || h==marker(FREE){return Err(b"Empty slot");}
    if h==marker(PREP){return Err(b"Uncommitted copy");}
    if &h[..8]!=HOLD || !valid(&h) || h[8]==0 || h[8]>64 ||
        u16::from_le_bytes([h[9],h[10]]) as usize>crate::tree::MAX {return Err(b"Bad vault header");}
    Ok(h)
}
pub fn store(path:&[u8],data:&[u8],hash:&[u8;32],dynamic:bool)->Result<usize>{
    if !READY.load(Relaxed){return Err(IO);}
    if path.len()>64 || !canonical(path) {return Err(b"Absolute path required");}
    if Sha256::digest(data)[..]!=hash[..]{return Err(b"Source digest mismatch");}
    for slot in 1..=8 {
        let lba=base(slot)?;
        let prev=read(lba)?;
        if prev==[0;512] {
            for j in 1..65 {if read(lba+j)?!=[0;512]{return Err(b"Unknown vault data");}}
        } else if prev!=marker(FREE) && prev!=marker(PREP) {continue;}
        write(lba,marker(PREP))?;
        for (i,chunk) in data.chunks(512).enumerate(){
            let mut b=[0;512];b[..chunk.len()].copy_from_slice(chunk);
            write(lba+i+1,b)?;
        }
        let mut h=marker(HOLD);
        h[8]=path.len() as u8;
        h[11]=dynamic as u8;
        h[9..11].copy_from_slice(&(data.len() as u16).to_le_bytes());
        h[16..48].copy_from_slice(hash);
        h[48..48+path.len()].copy_from_slice(path);
        seal(&mut h);
        write(lba,h)?;
        return Ok(slot);
    }
    Err(b"Vault full or damaged")
}
fn canonical(path:&[u8])->bool {
    path.starts_with(b"/") && path[1..].split(|&b|b==b'/')
        .all(|part|crate::tree::Node::named(0,part,crate::tree::FILE).is_ok())
}
pub fn restore(slot:usize)->Result<()>{
    let h=header(slot)?;
    let path=&h[48..48+h[8] as usize];
    if !canonical(path){return Err(b"Bad vault path");}
    let len=u16::from_le_bytes([h[9],h[10]]) as usize;
    let lba=base(slot)?;
    crate::files::recover(path,len,h[11],|dst|{
        for (i,chunk) in dst.chunks_mut(512).enumerate(){
            chunk.copy_from_slice(&read(lba+i+1)?[..chunk.len()]);
        }
        if Sha256::digest(&*dst)[..]!=h[16..48]{return Err(b"Vault digest mismatch");}
        Ok(())
    })?;
    // If interrupted here, both copies survive and retry checks equality.
    write(lba,marker(FREE))
}
pub fn show(slot:usize)->Result<()> {
    let h=header(slot)?;
    shell::out(&shell::label_num(b"Quarantine slot ",slot as u64),crate::CYAN);
    for line in h[48..48+h[8] as usize].chunks(27){shell::out(line,crate::WHITE);}
    Ok(())
}
