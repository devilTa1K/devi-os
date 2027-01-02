//! Dedicated QEMU acquisition mode. Read-only FAT32, ext4 and NTFS partition snapshots.
//! Copy to a labeled evidence disk. Publish only after full readback.
use alloc::{format, string::String, vec::Vec};
use core::sync::atomic::{AtomicBool,Ordering::Relaxed};
use sha2::{Digest,Sha256};
use crate::{disk,tree::Result,shell};

type Sector = [u8;512];
static ACTIVE:AtomicBool=AtomicBool::new(false);
const BAD:&[u8]=b"Invalid or unsupported disk layout";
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


#[path="native_formats.rs"]
mod formats;
use formats::Volume;

struct Entry {
    name:String, size:usize, offset:usize, method:&'static str,
    // Physical sector runs in logical file order, or MFT-resident bytes.
    runs:Vec<(usize,usize)>, resident:Vec<u8>,
}
impl Entry {
    fn sector(&self,mut i:usize)->Result<usize>{
        for &(base,n) in &self.runs {
            if i<n{return Ok(base+i);}
            i-=n;
        }
        Err(BAD)
    }
    fn first(&self)->usize {self.runs.first().map_or(0,|r|r.0)}
    fn block(&self,i:usize,fs:&Volume)->Result<Sector>{
        if !self.resident.is_empty(){
            let mut block=[0;512];
            let start=i*512;
            let n=(self.size-start).min(512);
            block[..n].copy_from_slice(&self.resident[start..start+n]);
            return Ok(block);
        }
        let sector=self.sector(i)?;
        if !fs.free(sector)?{return Err(b"Allocated data. Stopped before publishing.");}
        read(false,sector)
    }
}
fn add(items:&mut Vec<Entry>,entry:Entry)->Result<()>{
    if items.len()==LIMIT{return Err(b"256 results reached. Narrow the source.");}
    items.push(entry);
    Ok(())
}
fn safe(c:u8)->char {if c.is_ascii_graphic() && c!=b'|' {c as char}else{'?'}}
fn short(row:&[u8])->String{
    let mut name=String::new();
    for (i,&c) in row[..11].iter().enumerate(){
        if i==8 && c!=32 {name.push('.');}
        if c!=32 {name.push(safe(c));}
    }
    name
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
    fn list(&self,root:usize,items:&mut Vec<Entry>)->Result<()>{
        let mut dirs=alloc::vec![(root,String::new())];
        let mut visited=Vec::new();
        let mut sectors=0;
        while let Some((mut c,path))=dirs.pop(){
            'chain:loop {
                if visited.contains(&c){return Err(BAD);}
                visited.push(c);
                let next=self.next(c)?;
                if next<0xffffff8 && !(2..self.end).contains(&next){return Err(BAD);}
                for lba in self.lba(c)..self.lba(c)+self.per {
                    if sectors==2048 {return Err(b"Directory scan exceeds 2048 sectors");}
                    sectors+=1;
                    let data=read(false,lba)?;
                    for (index,row) in data.chunks_exact(32).enumerate(){
                        if row[0]==0 {break 'chain;}
                        if row[0]==b'.' || row[11]&0xc8!=0 {continue;}
                        let first=word(row,20)*65536+word(row,26);
                        if row[11]&16!=0 {
                            if row[0]!=0xe5 {
                                if dirs.len()>=256 || path.len()>140{return Err(b"Directory traversal limit");}
                                dirs.push((first,format!("{}/{}",path,short(row))));
                            }
                            continue;
                        }
                        let size=num(row,28);
                        if row[0]!=0xe5 || first<2 || size==0 || first+size.div_ceil(512*self.per)>self.end {continue;}
                        add(items,Entry{name:format!("{}/{}",path,short(row)),size,offset:lba*512+index*32,
                            method:"Deleted FAT32 / contiguous layout assumed",
                            runs:alloc::vec![(self.lba(first),size.div_ceil(512))],resident:Vec::new()})?;
                    }
                }
                if next>=0xffffff8 {break;}
                c=next;
            }
        }
        Ok(())
    }
}

// Aligned PNG carving. Check allocation before each read, validate every CRC,
// and never treat a missing terminator as an end-of-file.
fn png(fs:&Volume,start:usize)->Result<usize>{
    let mut sector=[0;512];
    let mut pos=0;
    let mut byte=||->Result<u8>{
        if pos>=4*1024*1024{return Err(BAD);}
        if pos%512==0{
            let lba=start+pos/512;
            if !fs.free(lba)?{return Err(BAD);}
            sector=read(false,lba)?;
        }
        let b=sector[pos%512];pos+=1;Ok(b)
    };
    for b in b"\x89PNG\r\n\x1a\n" {if byte()?!=*b{return Err(BAD);}}
    let mut data=false;
    for i in 0..4096 {
        let length=u32::from_be_bytes([byte()?,byte()?,byte()?,byte()?]) as usize;
        let mut tag=[0;4];
        let mut crc=u32::MAX;
        for j in 0..length+4 {
            let b=byte()?;
            if j<4{tag[j]=b;}
            crc^=b as u32;
            for _ in 0..8 {crc=(crc>>1)^if crc&1==1{0xedb88320}else{0};}
        }
        let expected=u32::from_be_bytes([byte()?,byte()?,byte()?,byte()?]);
        if !crc!=expected || (i==0 && (&tag!=b"IHDR" || length!=13)){return Err(BAD);}
        if &tag==b"IDAT" && length>0 {data=true;}
        if &tag==b"IEND" {
            if !data || length!=0{return Err(BAD);}
            return Ok(pos);
        }
    }
    Err(BAD)
}

struct Job {
    index:usize, hash:Sha256, check:Option<[u8;32]>, verify_only:bool, header:usize,
}
pub struct Recovery {
    layout:Option<Volume>, items:Vec<Entry>, selected:usize, job:Option<Job>,
    queue:Vec<usize>, carving:Option<usize>, completed:usize,
}
impl Recovery {
    pub const fn new()->Self {
        Self{layout:None,items:Vec::new(),selected:0,job:None,queue:Vec::new(),carving:None,completed:0}
    }
    pub fn running(&self)->bool {self.job.is_some() || self.carving.is_some()}
    pub fn cancel(&mut self){self.job=None;self.carving=None;}
    fn select(&self)->Result<String>{
        let fs=self.layout.as_ref().ok_or(BAD)?;
        if self.items.is_empty(){return Ok(format!("{}   /   No deleted entries found|Use Carve PNG to search free space.",fs.name()));}
        let e=&self.items[self.selected];
        let q=self.queue.iter().position(|&i|i==self.selected)
            .map(|i|format!("Queued #{}",i+1)).unwrap_or_else(||String::from("Not queued"));
        Ok(format!("{}   /   {} of {}   /   {}|{}|{} bytes   /   source offset {}|{}|Queue   /   {} selected   /   {} completed this run|Toggle adds or removes this file. Recover runs the queue or current item.|Recovered bytes may differ from the original.",
            fs.name(),self.selected+1,self.items.len(),q,e.name,e.size,e.offset,e.method,self.queue.len(),self.completed))
    }
    pub fn action(&mut self,button:usize)->Result<String>{
        if !shell::operator_active(){return Err(b"Operator required");}
        if button<=1 {
            *self=Self::new();
            let fs=Volume::load()?;
            if button==1 {
                self.carving=Some(fs.start());
                self.layout=Some(fs);
                return Ok(String::from("Searching for PNG files in free space"));
            }
            fs.list(&mut self.items)?;
            self.layout=Some(fs);
            return self.select();
        }
        if self.layout.is_none(){return Err(b"Choose Scan or Carve PNG first");}
        let n=self.items.len();
        if n==0{return Err(b"No entries");}
        match button {
            2=>self.selected=(self.selected+n-1)%n,
            3=>self.selected=(self.selected+1)%n,
            4|6=>{
                if button==4 {
                    self.completed=0;
                    if self.queue.is_empty(){self.queue.push(self.selected);}
                    self.selected=self.queue[0];
                }
                self.begin(button==6)?;
                return Ok(String::from("Checking evidence disk"));
            }
            5=>{
                if let Some(pos)=self.queue.iter().position(|&i|i==self.selected){
                    self.queue.remove(pos);
                }else{self.queue.push(self.selected);}
            }
            7=>self.queue=(0..n).collect(),
            8=>self.queue.clear(),
            _=>return Err(b"Unknown recovery control"),
        }
        self.select()
    }

    fn begin(&mut self,verify:bool)->Result<()>{
        let e=&self.items[self.selected];
        let label=read(true,0)?;
        let capacity=num(&label,8);
        if &label[..8]!=b"DTOUT058" || label[12..].iter().any(|&v|v!=0) || capacity>1<<28 {
            return Err(b"Bad output volume");
        }
        let mut header=1;
        // Previous receipts are immutable. The first zero header is the only
        // writable slot. A torn receipt stops the walk.
        for _ in 0..512 {
            if header>=capacity {return Err(b"Output full");}
            let head=read(true,header)?;
            let check=if head==[0;512] {
                if verify{return Err(b"No saved receipt for this entry");}
                if header+1+e.size.div_ceil(512)>capacity{return Err(b"Output full");}
                None
            } else {
                if &head[..8]!=MAGIC || num(&head,8)==0 || Sha256::digest(&head[..480])[..]!=head[480..] {
                    return Err(b"Damaged receipt. Refusing to append.");
                }
                let next=header+1+num(&head,8).div_ceil(512);
                if next>capacity{return Err(b"Invalid receipt bounds");}
                if num(&head,8)!=e.size || num(&head,12)!=e.first() || num64(&head,64)!=e.offset {
                    header=next;continue;
                }
                if !verify{return Err(b"Already saved. Remove from queue to continue.");}
                Some(head[32..64].try_into().unwrap())
            };
            self.job=Some(Job{index:0,hash:Sha256::new(),check,verify_only:verify,header});
            return Ok(());
        }
        Err(b"Receipt limit reached")
    }
    fn carve(&mut self,mut cursor:usize)->Result<String>{
        let fs=self.layout.as_ref().ok_or(BAD)?;
        for _ in 0..512 {
            if cursor>=fs.sectors || self.items.len()==LIMIT {
                self.selected=0;
                if self.items.is_empty(){return Ok(String::from("No intact aligned PNGs found"));}
                return self.select();
            }
            let b=read(false,cursor)?;
            if b.starts_with(b"\x89PNG\r\n\x1a\n") {
                if let Ok(size)=png(fs,cursor){
                    add(&mut self.items,Entry{name:format!("png-{}.png",cursor*512),size,offset:cursor*512,
                        method:"Carved PNG / contiguous free space / chunk CRCs verified",
                        runs:alloc::vec![(cursor,size.div_ceil(512))],resident:Vec::new()})?;
                }
            }
            cursor+=fs.unit;
        }
        self.carving=Some(cursor);
        Ok(format!("Carving PNG   /   {}%   /   {} found|Stop keeps the candidates already found.",cursor*100/fs.sectors,self.items.len()))
    }
    pub fn advance(&mut self)->Result<String>{
        if let Some(cursor)=self.carving.take(){return self.carve(cursor);}
        let mut j=self.job.take().ok_or(IO)?;
        let e=&self.items[self.selected];
        let fs=self.layout.as_ref().ok_or(BAD)?;
        let total=e.size.div_ceil(512);
        let end=total.min(j.index+64);
        for i in j.index..end {
            if !shell::operator_active(){return Err(b"Operator session ended");}
            let n=512.min(e.size-i*512);
            let dest=j.header+1+i;
            let data=if j.check.is_some(){read(true,dest)?}else{
                let mut block=e.block(i,fs)?;
                block[n..].fill(0);
                write(dest,&mut block)?;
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
                    if !shell::operator_active() || read(true,j.header)?!=[0;512]{return Err(b"Output changed or session ended");}
                    let mut h=[0;512];
                    h[..8].copy_from_slice(MAGIC);
                    put(&mut h,8,e.size);put(&mut h,12,e.first());
                    h[32..64].copy_from_slice(&digest);
                    h[64..72].copy_from_slice(&(e.offset as u64).to_le_bytes());
                    for (dst,src) in h[72..240].iter_mut().zip(e.name.bytes()){*dst=src;}
                    for (dst,src) in h[240..360].iter_mut().zip(e.method.bytes()){*dst=src;}
                    let seal=Sha256::digest(&h[..480]);
                    h[480..].copy_from_slice(&seal);
                    // A cancelled longer copy may have left bytes beyond this file.
                    let tail=j.header+1+total;
                    if tail<num(&read(true,0)?,8){write(tail,&mut [0;512])?;}
                    write(j.header,&mut h)?;
                    if read(true,j.header)?!=h{return Err(IO);}
                    crate::audit::record(crate::audit::SESSION,0,12);
                    self.completed+=1;
                    self.queue.remove(0);
                    if let Some(&next)=self.queue.first(){
                        self.selected=next;
                        self.begin(false)?;
                        return Ok(format!("{} saved   /   {} remaining",self.completed,self.queue.len()));
                    }
                }
                let mut hex=[0;64];
                crate::evidence::hex(&digest,&mut hex);
                return Ok(format!("Output verified   /   {} completed this run|{}|{} bytes   /   SHA-256|{}|{}|Close QEMU to export completed exhibits.",
                    self.completed,e.name,e.size,core::str::from_utf8(&hex).unwrap(),e.method));
            }
            j.index=0;j.check=Some(digest);
        }
        let text=format!("{}   /   {}%|{}   /   {} bytes|{} saved   /   {} queued   /   Stop cancels active work.",
            if j.check.is_some(){"Verifying"}else{"Copying"},j.index*100/total,e.name,e.size,self.completed,self.queue.len());
        self.job=Some(j);
        Ok(text)
    }
}

fn num64(s:&[u8],i:usize)->usize {u64::from_le_bytes(s[i..i+8].try_into().unwrap()) as usize}
