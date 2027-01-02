//! Dedicated QEMU acquisition mode. The source is a FAT32 partition snapshot.
//! Copy to one fresh, labeled evidence disk. Publish only after full readback.
use alloc::{format, string::String, vec::Vec};
use core::sync::atomic::{AtomicBool,Ordering::Relaxed};
use sha2::{Digest,Sha256};
use crate::{disk,tree::Result,shell};

type Sector = [u8;512];
static ACTIVE:AtomicBool=AtomicBool::new(false);
const BAD:&[u8]=b"Invalid FAT32 geometry or chain";
const IO:&[u8]=b"Evidence disk I/O failed";
const MAGIC:&[u8]=b"DTCOPY58";
const LIMIT:usize=256;

pub fn init(){
    let mut flag=[0;4];
    if crate::dpm::firmware(b"opt/deviltalk/fat58\0",&mut flag).is_some() && flag[0]==b'1' {
        ACTIVE.store(true,Relaxed);
    }
}
pub fn active()->bool {ACTIVE.load(Relaxed)}
fn read(out:bool,lba:usize)->Result<Sector>{
    let mut data=[0;512];
    disk::evidence(out,lba,&mut data,false).ok_or(IO)?;
    Ok(data)
}
fn write(lba:usize,data:&mut Sector)->Result<()>{
    disk::evidence(true,lba,data,true).ok_or(IO)
}
fn word(b:&[u8],i:usize)->usize {u16::from_le_bytes([b[i],b[i+1]]) as usize}
fn num(b:&[u8],i:usize)->usize {u32::from_le_bytes(b[i..i+4].try_into().unwrap()) as usize}
fn put(b:&mut Sector,i:usize,n:usize){b[i..i+4].copy_from_slice(&(n as u32).to_le_bytes());}

#[derive(Clone,Copy)]
struct Entry {name:[u8;11],first:usize,size:usize,offset:usize}
impl Entry {
    fn hint(self)->String {
        let mut name=String::from("?");
        for (i,&c) in self.name.iter().enumerate().skip(1){
            if i==8 && c!=32 {name.push('.');}
            if c!=32 {name.push(if c.is_ascii_graphic() && c!=b'|' {c as char}else{'?'});}
        }
        name
    }
}
struct Layout {fat:usize, length:usize, copies:usize, per:usize, end:usize, first:usize}
impl Layout {
    fn load(b:&Sector)->Result<Self>{
        let (fat,length,copies,per,total)=(word(b,14),num(b,36),b[16] as usize,b[13] as usize,num(b,32));
        let first=fat+length*copies;
        if word(b,510)!=0xaa55 || word(b,11)!=512 || word(b,17)!=0 || word(b,22)!=0
            || word(b,40)&128!=0 || word(b,42)!=0 || total>1<<28 || total<=first
            || fat==0 || !(1..=2).contains(&copies) || !per.is_power_of_two() || per>128 {
            return Err(BAD);
        }
        let end=(total-first)/per+2;
        if end<65527 || end>length*128 || end>0xffffff0 {return Err(BAD);}
        Ok(Self{fat,length,copies,per,end,first})
    }
    fn lba(&self,c:usize)->usize {self.first+(c-2)*self.per}
    fn next(&self,c:usize)->Result<usize>{
        if !(2..self.end).contains(&c){return Err(BAD);}
        let lba=self.fat+c/128;
        let entry=|lba|->Result<usize>{Ok(num(&read(false,lba)?,(c%128)*4)&0xfffffff)};
        let value=entry(lba)?;
        if self.copies==2 && entry(lba+self.length)?!=value{return Err(b"FAT copies disagree");}
        Ok(value)
    }
    fn list(&self,mut c:usize,items:&mut Vec<Entry>)->Result<()>{
        let mut visited=Vec::new();
        let mut sectors=0;
        loop {
            if visited.contains(&c){return Err(BAD);}
            visited.push(c);
            let next=self.next(c)?;
            if next<0xffffff8 && !(2..self.end).contains(&next){return Err(BAD);}
            for lba in self.lba(c)..self.lba(c)+self.per {
                if sectors==512 {return Err(b"Root exceeds 512 sectors");}
                sectors+=1;
                let data=read(false,lba)?;
                for (index,row) in data.chunks_exact(32).enumerate(){
                    if row[0]==0 {return Ok(());}
                    if row[0]!=0xe5 || row[11]&0xd8!=0 {continue;}
                    let first=word(row,20)*65536+word(row,26);
                    let size=num(row,28);
                    if first<2 || size==0 || first+size.div_ceil(512*self.per)>self.end {continue;}
                    if items.len()==LIMIT {return Err(b"More than 256 entries. Use host scan.");}
                    items.push(Entry{name:row[..11].try_into().unwrap(),first,size,offset:lba*512+index*32});
                }
            }
            if next>=0xffffff8 {return Ok(());}
            c=next;
        }
    }
}

struct Job {
    index:usize, hash:Sha256, check:Option<[u8;32]>, verify_only:bool,
}
pub struct Recovery {
    layout:Option<Layout>, items:Vec<Entry>, selected:usize, job:Option<Job>,
}
impl Recovery {
    pub const fn new()->Self {Self{layout:None,items:Vec::new(),selected:0,job:None}}
    pub fn running(&self)->bool {self.job.is_some()}
    pub fn cancel(&mut self){self.job=None;}
    pub fn action(&mut self,button:usize)->Result<String>{
        if !shell::operator_active(){return Err(b"Operator required");}
        if button==0 {
            *self=Self::new();
            let boot=read(false,0)?;
            let fs=Layout::load(&boot)?;
            fs.list(num(&boot,44),&mut self.items)?;
            self.layout=Some(fs);
        }
        if self.layout.is_none(){return Err(b"Select FAT32 scan first");}
        let n=self.items.len();
        if n==0{return Err(b"No deleted root files found");}
        match button {
            0=>{}, 2=>self.selected=(self.selected+n-1)%n, 3=>self.selected=(self.selected+1)%n,
            4|6=>{
                let entry=self.items[self.selected];
                let label=read(true,0)?;
                if &label[..8]!=b"DTOUT058" || label[12..].iter().any(|&v|v!=0)
                    || num(&label,8)<entry.size.div_ceil(512)+2 {return Err(b"Invalid or small output disk");}
                let head=read(true,1)?;
                let check=if button==6 {
                    if &head[..8]!=MAGIC || num(&head,8)!=entry.size || num(&head,12)!=entry.first
                        || head[16..27]!=entry.name || num64(&head,64)!=entry.offset
                        || Sha256::digest(&head[..480])[..]!=head[480..] {
                        return Err(b"No valid receipt for this entry");
                    }
                    Some(head[32..64].try_into().unwrap())
                } else {
                    if head!=[0;512]{return Err(b"Output already used. Start a new session.");}
                    None
                };
                self.job=Some(Job{index:0,hash:Sha256::new(),check,verify_only:button==6});
                return Ok(String::from("Checking evidence disk"));
            }
            _=>return Err(b"Choose FAT32 scan, Previous, Next, Recover or Verify"),
        }
        let e=self.items[self.selected];
        Ok(format!("Deleted root entry   /   {} of {}|{}   /   {} bytes|First cluster {}   /   directory offset {}|Assumes contiguous data. Original contents are unverified.|Allocated clusters or inconsistent FAT copies stop recovery.|Confirm Recover to save one exhibit to a new disk.",self.selected+1,n,e.hint(),e.size,e.first,e.offset))
    }
    pub fn advance(&mut self)->Result<String>{
        let mut j=self.job.take().ok_or(IO)?;
        let e=self.items[self.selected];
        let fs=self.layout.as_ref().ok_or(BAD)?;
        let total=e.size.div_ceil(512);
        let end=total.min(j.index+64);
        for i in j.index..end {
            if !shell::operator_active(){return Err(b"Operator session ended");}
            let n=512.min(e.size-i*512);
            let data=if j.check.is_some(){read(true,2+i)?}else{
                if i%fs.per==0 && fs.next(e.first+i/fs.per)?!=0 {return Err(b"Cluster allocated. Copy not published.");}
                let mut block=read(false,fs.lba(e.first)+i)?;
                block[n..].fill(0);
                write(2+i,&mut block)?;
                block
            };
            j.hash.update(&data[..n]);
        }
        j.index=end;
        if end==total {
            let digest:[u8;32]=j.hash.finalize_reset().into();
            if let Some(expected)=j.check {
                if expected!=digest {return Err(b"Readback SHA-256 mismatch");}
                if !j.verify_only {
                    if !shell::operator_active() || read(true,1)?!=[0;512]{return Err(b"Output changed or session ended");}
                    let mut h=[0;512];
                    h[..8].copy_from_slice(MAGIC);
                    put(&mut h,8,e.size); put(&mut h,12,e.first);
                    h[16..27].copy_from_slice(&e.name);
                    h[32..64].copy_from_slice(&digest);
                    h[64..72].copy_from_slice(&(e.offset as u64).to_le_bytes());
                    let seal=Sha256::digest(&h[..480]);
                    h[480..].copy_from_slice(&seal);
                    write(1,&mut h)?;
                    if read(true,1)?!=h{return Err(IO);}
                    crate::audit::record(crate::audit::SESSION,0,12);
                }
                let mut hex=[0;64];
                crate::evidence::hex(&digest,&mut hex);
                return Ok(format!("Output verified   /   {}   /   {} bytes|FAT32 root   /   first cluster {}|SHA-256 of recovered bytes|{}|Contiguous recovery. Original contents are unverified.|Close QEMU to export the exhibit on the host.",e.hint(),e.size,e.first,core::str::from_utf8(&hex).unwrap()));
            }
            j.index=0;
            j.check=Some(digest);
        }
        let text=format!("{}   /   {}%|{}   /   {} bytes|Select Stop to cancel.",if j.check.is_some(){"Verifying"}else{"Copying"},j.index*100/total,e.hint(),e.size);
        self.job=Some(j);
        Ok(text)
    }
}

fn num64(s:&Sector,i:usize)->usize {u64::from_le_bytes(s[i..i+8].try_into().unwrap()) as usize}
