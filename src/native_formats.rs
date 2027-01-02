//! Bounded parsers for raw partition snapshots. No mounts or journal replay.
use super::*;

pub(super) struct Volume {kind:Kind, pub unit:usize, pub sectors:usize}
enum Kind {Fat(Layout), Ext(Ext), Nt(Nt)}
impl Volume {
    pub fn load()->Result<Self>{
        let b=read(false,0)?;
        if &b[3..11]==b"NTFS    " {
            let n=Nt::load(&b)?;
            return Ok(Self{unit:n.unit,sectors:n.sectors,kind:Kind::Nt(n)});
        }
        if &b[82..90]==b"FAT32   "{
            let f=Layout::load(&b)?;
            return Ok(Self{unit:f.per,sectors:num(&b,32),kind:Kind::Fat(f)});
        }
        let ext=Ext::load()?;
        Ok(Self{unit:ext.unit,sectors:ext.blocks*ext.unit,kind:Kind::Ext(ext)})
    }
    pub fn name(&self)->&'static str{
        match &self.kind {Kind::Fat(_)=>"FAT32",Kind::Ext(_)=>"ext4",Kind::Nt(_)=>"NTFS"}
    }
    pub fn list(&self,items:&mut Vec<Entry>)->Result<()>{
        match &self.kind {
            Kind::Fat(f)=>f.list(num(&read(false,0)?,44),items),
            Kind::Ext(e)=>e.list(items),
            Kind::Nt(n)=>n.list(items),
        }
    }
    pub fn start(&self)->usize {
        match &self.kind {Kind::Fat(f)=>f.first,_=>0}
    }
    pub fn free(&self,lba:usize)->Result<bool>{
        if lba>=self.sectors{return Ok(false);}
        match &self.kind {
            Kind::Fat(f)=>{
                if lba<f.first{return Ok(false);}
                let c=(lba-f.first)/f.per+2;
                Ok(c<f.end && f.next(c)?==0)
            }
            Kind::Ext(e)=>e.free(lba/e.unit),
            Kind::Nt(n)=>Ok(!used(&n.bitmap,lba/n.unit)?),
        }
    }
}

struct Group{block:usize,inode:usize,table:usize,flags:usize,unused:usize}
struct Ext{unit:usize,blocks:usize,first:usize,bpg:usize,ipg:usize,size:usize,groups:Vec<Group>}
fn bit(base:usize,i:usize)->Result<bool>{
    Ok(read(false,base+i/4096)?[i/8%512] & (1<<(i%8))!=0)
}
impl Ext {
    fn load()->Result<Self>{
        let s=read(false,2)?;
        let log=num(&s,24);
        let flags=num(&s,96);
        if word(&s,56)!=0xef53 || log>2 || flags&64==0 || flags&(4|16|0x10000)!=0
            || num(&s,100)&0x200!=0 || num(&s,336)!=0 {return Err(BAD);}
        let unit=2usize<<log;
        let (blocks,first,bpg,ipg,size)=(num(&s,4),num(&s,20),num(&s,32),num(&s,40),word(&s,88));
        let width=if flags&128!=0 {word(&s,254)}else{32};
        if first!=usize::from(log==0) || blocks<=first || blocks*unit>1<<28 || bpg==0 || ipg==0
            || ipg>4096*unit || bpg>4096*unit || !matches!(size,128|256|512) || !matches!(width,32|64) {return Err(BAD);}
        let count=(blocks-first).div_ceil(bpg);
        if count>1024 || count!=num(&s,0).div_ceil(ipg){return Err(BAD);}
        let mut groups=Vec::new();
        for i in 0..count {
            let data=read(false,(first+1)*unit+i*width/512)?;
            let d=&data[i*width%512..];
            let (block,inode,table)=(num(d,0),num(d,4),num(d,8));
            if block==0 || block>=blocks || inode==0 || inode>=blocks || table==0
                || table*unit+ipg*size/512>blocks*unit || (width==64 && d[32..44].iter().any(|&c|c!=0)) {return Err(BAD);}
            groups.push(Group{block:block*unit,inode:inode*unit,table:table*unit,flags:word(d,18),unused:word(d,28)});
        }
        Ok(Self{unit,blocks,first,bpg,ipg,size,groups})
    }
    fn free(&self,b:usize)->Result<bool>{
        if b<self.first || b>=self.blocks{return Ok(false);}
        let idx=b-self.first;
        let g=&self.groups[idx/self.bpg];
        Ok(g.flags&2==0 && !bit(g.block,idx%self.bpg)?)
    }
    fn list(&self,items:&mut Vec<Entry>)->Result<()>{
        let mut scanned=0;
        for (group,g) in self.groups.iter().enumerate(){
            if g.flags&1!=0{continue;}
            let n=self.ipg.checked_sub(g.unused).ok_or(BAD)?;
            let mut bitmap=[0;512];
            for i in 0..n {
                if i%4096==0 {bitmap=read(false,g.inode+i/4096)?;}
                if bitmap[i/8%512]&(1<<(i%8))!=0 {continue;}
                scanned+=1;
                if scanned>32768{return Err(b"Inode scan limit reached");}
                let offset=g.table*512+i*self.size;
                let data=read(false,offset/512)?;
                let row=&data[offset%512..];
                let size=num(row,4);
                let flags=num(row,32);
                let entries=word(row,42);
                if word(row,0)&0xf000!=0x8000 || word(row,26)!=0 || num(row,20)==0 ||
                    flags&0x80000==0 || flags&(0x800|0x10000000|4)!=0 || num(row,108)!=0 ||
                    size==0 || word(row,40)!=0xf30a || word(row,46)!=0 || !(1..=4).contains(&entries){continue;}
                let mut runs=Vec::new();
                let mut logical=0;
                for j in 0..entries {
                    let pos=52+j*12;
                    let (len,start)=(word(row,pos+4),num(row,pos+8));
                    if num(row,pos)!=logical || word(row,pos+6)!=0 || len==0 || len>32768 || start+len>self.blocks ||
                        runs.iter().any(|&(base,n)|start*self.unit<base+n && base<(start+len)*self.unit){
                        runs.clear();break;
                    }
                    runs.push((start*self.unit,len*self.unit));
                    logical+=len;
                }
                if !runs.is_empty() && logical==size.div_ceil(512*self.unit){
                    add(items,Entry{name:format!("inode-{}",group*self.ipg+i+1),size,offset,
                        method:"Deleted ext4 / inline extents",runs,resident:Vec::new()})?;
                }
            }
        }
        Ok(())
    }
}

type Map=Vec<(usize,usize)>;
fn sector(map:&Map,mut i:usize)->Result<usize>{
    for &(base,n) in map {if i<n{return Ok(base+i);}i-=n;}
    Err(BAD)
}
fn used(map:&Map,i:usize)->Result<bool>{bit(sector(map,i/4096)?,i%4096)}
fn runs(attr:&[u8],unit:usize,limit:usize)->Result<(Map,usize)>{
    if attr.len()<64 || attr[8]!=1 || num64(attr,16)!=0 || word(attr,12)!=0 {return Err(BAD);}
    let size=num64(attr,48);
    let mut p=word(attr,32);
    if p<64 || size==0 || size>limit*512 || num64(attr,56)!=size {return Err(BAD);}
    let mut map=Vec::new();
    let mut cluster=0i64;
    let mut total=0;
    while p<attr.len() && attr[p]!=0 {
        let a=(attr[p]&15) as usize;
        let b=(attr[p]>>4) as usize;
        p+=1;
        if !(1..=4).contains(&a) || !(1..=4).contains(&b) || p+a+b>attr.len() || map.len()>=32{return Err(BAD);}
        let mut len=[0u8;4];len[..a].copy_from_slice(&attr[p..p+a]);p+=a;
        let mut delta=[if attr[p+b-1]&128!=0{255}else{0};4];
        delta[..b].copy_from_slice(&attr[p..p+b]);p+=b;
        cluster+=i32::from_le_bytes(delta) as i64;
        if cluster<=0{return Err(BAD);}
        let (base,n)=(cluster as usize*unit,u32::from_le_bytes(len) as usize*unit);
        if n==0 || base+n>limit || map.iter().any(|&(l,k)|base<l+k && l<base+n){return Err(BAD);}
        map.push((base,n));total+=n;
    }
    if p>=attr.len() || total<size.div_ceil(512) || num64(attr,24)!=total/unit-1{return Err(BAD);}
    Ok((map,size))
}
fn fix(row:&mut [u8])->Result<()>{
    let p=word(row,4);
    if &row[..4]!=b"FILE" || p<40 || p+6>word(row,20) || p+6>510 || word(row,6)!=3 ||
        num(row,24)>1024 || word(row,510)!=word(row,p) || word(row,1022)!=word(row,p){return Err(BAD);}
    row.copy_within(p+2..p+4,510);
    row.copy_within(p+4..p+6,1022);
    Ok(())
}
fn attr(row:&[u8],kind:usize)->Result<&[u8]>{
    let mut p=word(row,20);
    let end=num(row,24);
    let mut result=None;
    while p+4<=end {
        let tag=num(row,p);
        if tag==0xffffffff{return result.ok_or(BAD);}
        if tag==32 || p+24>end{return Err(BAD);}
        let length=num(row,p+4);
        if length<24 || p+length>end{return Err(BAD);}
        if tag==kind && row[p+9]==0 {
            if result.is_some() && kind==128{return Err(BAD);}
            result=Some(&row[p..p+length]);
        }
        p+=length;
    }
    Err(BAD)
}
fn value(a:&[u8])->Result<&[u8]>{
    let start=word(a,20);
    let end=start+num(a,16);
    if a[8]!=0 || word(a,12)!=0 || start<24 || end>a.len(){return Err(BAD);}
    Ok(&a[start..end])
}
fn record(first:usize,second:usize)->Result<Vec<u8>>{
    let mut r=Vec::with_capacity(1024);
    r.extend_from_slice(&read(false,first)?);
    r.extend_from_slice(&read(false,second)?);
    fix(&mut r)?;
    Ok(r)
}
struct Nt {unit:usize,sectors:usize,mft:Map,records:usize,used:Vec<u8>,bitmap:Map}
impl Nt {
    fn load(b:&Sector)->Result<Self>{
        let unit=b[13] as usize;
        let sectors=num64(b,40);
        if word(b,510)!=0xaa55 || word(b,11)!=512 || !unit.is_power_of_two() || unit>128 ||
            sectors<32 || sectors>1<<28 || !(b[64]==246 || b[64] as usize*unit==2){return Err(BAD);}
        let start=num64(b,48);
        if start>=sectors/unit{return Err(BAD);}
        let master=record(start*unit,start*unit+1)?;
        let (mft,size)=runs(attr(&master,128)?,unit,sectors)?;
        let records=size/1024;
        if !(16..=32768).contains(&records){return Err(b"Unsupported MFT size");}
        let a=attr(&master,176)?;
        let need=records.div_ceil(8);
        let mut used=Vec::new();
        if a[8]==0 {used.extend_from_slice(value(a)?);} else {
            let (map,n)=runs(a,unit,sectors)?;
            if n<need{return Err(BAD);}
            for i in 0..need.div_ceil(512){used.extend_from_slice(&read(false,sector(&map,i)?)?);}
        }
        if used.len()<need || used[0]&65!=65{return Err(BAD);}
        let entry=record(sector(&mft,12)?,sector(&mft,13)?)?;
        let (bitmap,n)=runs(attr(&entry,128)?,unit,sectors)?;
        if n*8<sectors/unit{return Err(BAD);}
        Ok(Self{unit,sectors,mft,records,used,bitmap})
    }
    fn list(&self,items:&mut Vec<Entry>)->Result<()>{
        for i in 16..self.records {
            if self.used[i/8]&(1<<(i%8))!=0 {continue;}
            let pos=sector(&self.mft,2*i)?;
            let Ok(r)=record(pos,sector(&self.mft,2*i+1)?) else {continue};
            if word(&r,22)!=0 || num64(&r,32)!=0 {continue;}
            let Ok(data)=attr(&r,128) else {continue};
            let mut name=format!("MFT-{}",i);
            if let Ok(v)=attr(&r,48).and_then(value) {
                if v.len()>=66 && v.len()>=66+v[64] as usize*2 {
                    name.push(' ');
                    for pair in v[66..].chunks_exact(2).take((v[64] as usize).min(48)){
                        name.push(if pair[1]==0 {safe(pair[0])}else{'?'});
                    }
                }
            }
            let mut item=Entry{name,offset:pos*512,size:0,method:"Deleted NTFS / resident",runs:Vec::new(),resident:Vec::new()};
            if data[8]==0 {
                let Ok(body)=value(data) else {continue};
                if body.is_empty(){continue;}
                item.size=body.len();
                item.resident.extend_from_slice(body);
            }else{
                let Ok((map,size))=runs(data,self.unit,self.sectors) else {continue};
                if size>u32::MAX as usize {continue;}
                item.runs=map;item.size=size;item.method="Deleted NTFS / data runs";
            }
            add(items,item)?;
        }
        Ok(())
    }
}
