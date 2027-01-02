//! Shared console filesystem. Ring-3 note and protected ROM handles are separate.
#[path = "browser.rs"]
pub mod browser;
use crate::tree::*;
use crate::{audit, shell::{label_num, out}, WHITE, GRAY, CYAN, RED};
use sha2::{Digest, Sha256};

pub struct Store {
    pub tree: Tree,
    pub data: [[u8; MAX]; N],
    pub stage: [u8; MAX],
    pub target: u8,
    pub dynamic:bool,
    generation: Option<u64>,
}

use core::sync::atomic::{AtomicUsize, Ordering};

const fn empty() -> Store {
    Store { tree: Tree::new(), data: [[0; MAX]; N], stage: [0; MAX], target: 0, dynamic:false, generation: None }
}

static STORES: [spin::Mutex<Store>; 3] = [const { spin::Mutex::new(empty()) }; 3];
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

pub fn mount() {
    #[cfg(feature = "notes-disk")]
    if crate::native_fat::active() { return; }
    for (index, volume) in STORES.iter().enumerate() {
        let mut s = volume.lock();
        s.target = index as u8 + 1;
        #[cfg(feature = "notes-disk")]
        { s.generation = crate::volume::mount(&mut s); }
        #[cfg(not(feature = "notes-disk"))]
        { s.dynamic=true; s.generation = Some(0); }
    }
}

// The integrity tool never follows the console's private volume selector.
// Borrow the mounted view under its lock to avoid a mixed-generation scan.
pub fn inspect_shared<T>(inspect: impl FnOnce(&Store,u64) -> T) -> Option<T> {
    let s = STORES[0].lock();
    Some(inspect(&s,s.generation?))
}

// Operator-initiated quarantine always targets shared data, even from home.
// Keep the store locked across the verified copy and the unlink.
pub fn quarantine(path:&[u8])->Result<usize>{
    if !crate::shell::operator_active(){return Err(b"Operator required");}
    let mut s=STORES[0].lock();
    if s.generation.is_none(){return Err(b"Shared disk offline");}
    let id=s.tree.resolve(path)?;
    let node=s.tree.nodes[id];
    if node.kind!=FILE {return Err(b"Need a shared file");}
    s.tree.removable(id)?;
    let slot=crate::ops::store(path,&s.data[id][..node.size as usize],&node.digest,s.dynamic)?;
    if !crate::shell::operator_active(){return Err(b"Expired, copy retained");}
    s.change(id,Node::EMPTY,None)?;
    s.data[id].fill(0);
    Ok(slot)
}

pub fn recover(path:&[u8],len:usize,format:u8,fill:impl FnOnce(&mut [u8])->Result<()>)->Result<()>{
    if !crate::shell::operator_active(){return Err(b"Operator required");}
    let mut s=STORES[0].lock();
    if s.generation.is_none(){return Err(b"Shared disk offline");}
    if s.dynamic as u8!=format {return Err(b"Use original disk format");}
    let node=s.tree.destination(path,FILE)?;
    if len>MAX || (!s.dynamic && len>LEGACY){return Err(b"File exceeds disk limit");}
    fill(&mut s.stage[..len])?;
    if !crate::shell::operator_active(){return Err(b"Session expired");}
    if let Some(id)=s.tree.child(node.parent as usize,node.name()) {
        let current=s.tree.nodes[id];
        if current.kind==FILE && current.size as usize==len && s.data[id][..len]==s.stage[..len] {
            return Ok(());
        }
        return Err(b"Restore name in use");
    }
    let id=s.tree.vacant()?;
    s.change(id,node,Some(len))
}

pub fn private() -> bool { ACTIVE.load(Ordering::Relaxed) != 0 }

pub fn shared() {
    ACTIVE.store(0, Ordering::Relaxed);
}

// Only the console dispatcher calls this after checking the session.
// Keep even an offline home selected to avoid writing to public storage.
pub fn select_home(analyst: bool) {
    let index = if analyst { 2 } else { 1 };
    ACTIVE.store(index, Ordering::Relaxed);
    let mut s = STORES[index].lock();
    s.tree.cwd = 0;
    if s.generation.is_none() { out(b"home offline", RED); }
    else if analyst { out(b"analyst home", CYAN); }
    else { out(b"operator home", CYAN); }
}

fn split(arg: &[u8]) -> (&[u8], &[u8]) {
    let mut it = arg.splitn(2, |&b| b == b' ');
    (it.next().unwrap_or_default(), it.next().unwrap_or_default())
}

fn offset(s: &[u8]) -> Result<usize> {
    if s.is_empty() { return Ok(0); }
    core::str::from_utf8(s).ok().and_then(|v| v.parse().ok()).ok_or(b"invalid offset")
}

fn page(bytes: &[u8], start: usize) -> Result<()> {
    let data = bytes.get(start..).ok_or(&b"past end"[..])?;
    if data.is_empty() { out(b"(end)", GRAY); }
    for line in data.chunks(27).take(4) { out(line, WHITE); }
    Ok(())
}

impl Store {
    fn change(&mut self, id: usize, mut node: Node, size: Option<usize>) -> Result<()> {
        let old = self.tree.nodes[id];
        let next = self.generation.and_then(|g| g.checked_add(1)).ok_or(&b"volume offline"[..])?;
        if let Some(len) = size {
            if len>MAX || (!self.dynamic && len>LEGACY) {return Err(b"file too large");}
            node.start=if self.dynamic {self.tree.allocate(len)?} else {0};
            node.size = len as u16;
            node.bank = old.bank ^ 1;
            node.digest = Sha256::digest(&self.stage[..len]).into();
        }
        self.tree.nodes[id] = node;
        #[cfg(feature = "notes-disk")]
        if crate::volume::commit(self, next, size.map(|_| id)).is_none() {
            self.tree.nodes[id] = old;
            self.generation = None;
            return Err(b"write failed: offline");
        }
        if let Some(len) = size { self.data[id][..len].copy_from_slice(&self.stage[..len]); }
        self.generation = Some(next);
        audit::record(audit::VOLUME, 0, next);
        Ok(())
    }

    fn run(&mut self, cmd: &[u8], arg: &[u8]) -> Result<()> {
        let Some(_) = self.generation else { return Err(b"files offline"); };
        let (path, rest) = split(arg);
        let t = &self.tree;
        match cmd {
            b"fs" => {
                out(if cfg!(feature = "notes-disk") { b"files: IDE persistent" } else { b"files: RAM only" }, CYAN);
                out(match self.target {
                    2 => b"operator home", 3 => b"analyst home", _ => b"shared files"
                }, WHITE);
                out(&label_num(b"free entries ", t.nodes[1..].iter().filter(|n| n.kind == 0).count() as u64), WHITE);
                out(if self.dynamic {b"32 KiB/file | dynamic"} else {b"8 KiB/file | fixed"}, GRAY);
            }
            b"pwd" => {
                let mut pos = MAX;
                let mut i = t.cwd;
                while i != 0 {
                    let n = t.nodes[i];
                    self.stage[pos-n.name().len()..pos].copy_from_slice(n.name());
                    pos -= n.name().len()+1;
                    self.stage[pos] = b'/';
                    i = n.parent as usize;
                }
                if pos == MAX { pos -= 1; self.stage[pos] = b'/'; }
                page(&self.stage[pos..], offset(arg)?)?;
            }
            b"ls" | b"cd" => {
                let id = t.resolve(path)?;
                if !t.directory(id) { return Err(b"not a directory"); }
                if cmd == b"cd" {
                    if !rest.is_empty() { return Err(b"cd PATH"); }
                    self.tree.cwd = if path.is_empty() { 0 } else { id };
                    return self.run(b"pwd", b"");
                }
                let mut count = 0;
                for n in t.nodes.iter().filter(|n| n.kind != 0 && n.parent as usize == id)
                    .skip(offset(rest)?).take(4) {
                    let mut line = [b' '; 27];
                    line[0] = if n.kind == DIR { b'd' } else { b'-' };
                    line[2..2+n.name().len()].copy_from_slice(n.name());
                    out(&line, if n.kind == DIR { CYAN } else { WHITE });
                    count += 1;
                }
                if count == 0 { out(b"(end)", GRAY); }
            }
            _ if path.is_empty() => return Err(b"path required"),
            b"mkdir" | b"touch" | b"put" | b"append" | b"hex" => {
                let kind = if cmd == b"mkdir" { DIR } else { FILE };
                let node = t.destination(path, kind)?;
                let existing = t.child(node.parent as usize, node.name());
                if matches!(cmd, b"mkdir" | b"touch") && !rest.is_empty() { return Err(b"one path only"); }
                if kind == DIR {
                    if existing.is_some() { return Err(b"already exists"); }
                    return self.change(t.vacant()?, node, None);
                }
                let id = match existing {
                    Some(i) if t.directory(i) => return Err(b"is a directory"),
                    Some(i) => i,
                    None => t.vacant()?,
                };
                if cmd == b"touch" && existing.is_some() { out(b"exists", GRAY); return Ok(()); }
                let start = if matches!(cmd,b"append"|b"hex") { t.nodes[id].size as usize } else { 0 };
                self.stage[..start].copy_from_slice(&self.data[id][..start]);
                let len = if cmd == b"hex" {
                    if rest.len()%2 != 0 || !rest.iter().all(u8::is_ascii_hexdigit) { return Err(b"need hex byte pairs"); }
                    if start + rest.len()/2 > MAX { return Err(b"file too large"); }
                    for (i, pair) in rest.chunks_exact(2).enumerate() {
                        self.stage[start+i] = u8::from_str_radix(core::str::from_utf8(pair).unwrap(),16).unwrap();
                    }
                    start + rest.len()/2
                } else {
                    if start + rest.len() > MAX { return Err(b"file too large"); }
                    self.stage[start..start+rest.len()].copy_from_slice(rest);
                    start + rest.len()
                };
                self.change(id, node, Some(len))?;
            }
            _ => {
                let id = t.resolve(path)?;
                let node = t.nodes[id];
                let len = node.size as usize;
                match cmd {
                    b"stat" => {
                        out(if t.directory(id) { b"directory" } else { b"file" }, CYAN);
                        out(&label_num(b"bytes ", len as u64), WHITE);
                    }
                    b"rm" | b"rmdir" => {
                        if !rest.is_empty() || (cmd == b"rmdir") != t.directory(id) { return Err(b"rm FILE or rmdir DIR"); }
                        t.removable(id)?;
                        self.change(id, Node::EMPTY, None)?;
                    }
                    b"mv" | b"cp" => {
                        if id == 0 { return Err(b"root is fixed"); }
                        let mut dst = t.destination(rest, node.kind)?;
                        let parent = dst.parent as usize;
                        if t.child(parent, dst.name()).is_some() { return Err(b"already exists"); }
                        if cmd == b"cp" {
                            if t.directory(id) { return Err(b"copy files only"); }
                            self.stage[..len].copy_from_slice(&self.data[id][..len]);
                            self.change(t.vacant()?, dst, Some(len))?;
                        } else {
                            if t.under(parent, id) { return Err(b"directory cycle"); }
                            dst.start = node.start;
                            dst.digest = node.digest;
                            dst.bank = node.bank;
                            dst.size = node.size;
                            self.change(id, dst, None)?;
                        }
                    }
                    _ if t.directory(id) => return Err(b"is a directory"),
                    b"cat" if rest.starts_with(b"|") => {
                        // One bounded filter. Never dispatch a command read from file data.
                        let data=&self.data[id][..len];
                        match rest[1..].trim_ascii() {
                            b"count"=>out(&label_num(b"bytes ",len as u64),WHITE),
                            transform @ (b"upper"|b"lower")=>{
                                let preview=&mut self.stage[..len.min(108)];
                                preview.copy_from_slice(&data[..preview.len()]);
                                if transform==b"upper" {preview.make_ascii_uppercase();}
                                else {preview.make_ascii_lowercase();}
                                page(preview,0)?;
                            }
                            _=>return Err(b"use upper, lower or count"),
                        }
                    }
                    b"cat" => page(&self.data[id][..len], offset(rest)?)?,
                    b"dump" => {
                        const HEX: &[u8] = b"0123456789abcdef";
                        let start = offset(rest)?;
                        if start >= len { return Err(b"(end)"); }
                        for chunk in self.data[id][start..len].chunks(9).take(4) {
                            let mut line = [b' '; 27];
                            for (i, &b) in chunk.iter().enumerate() {
                                line[3*i] = HEX[(b>>4) as usize];
                                line[3*i+1] = HEX[(b&15) as usize];
                            }
                            out(&line, WHITE);
                        }
                    }
                    _ => return Err(b"unknown action"),
                }
            }
        }
        Ok(())
    }
}

pub fn command(cmd: &[u8], arg: &[u8]) {
    let mut store=STORES[ACTIVE.load(Ordering::Relaxed)].lock();
    let before=store.generation;
    match store.run(cmd, arg) {
        Err(e)=>out(e,RED),
        Ok(()) if before!=store.generation =>
            out(if cfg!(feature = "notes-disk") { b"saved to disk" } else { b"saved in RAM" }, CYAN),
        _=>{}
    }
}

// Ring-3 readers get one sequential handle per thread, limited to shared
// storage. No user-supplied inode numbers, pointers or home mount selectors.
// Syscalls use try_lock because the preempted console may hold the volume.
#[derive(Clone, Copy)]
struct Handle { id:usize, generation:u64, offset:usize }

static READERS:spin::Mutex<[Option<Handle>;250]>=spin::Mutex::new([None;250]);

pub fn close_reader(tid:usize) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        if let Some(slot)=READERS.lock().get_mut(tid) { *slot=None; }
    });
}

pub fn open_reader(tid:usize,path:&[u8])->Option<usize> {
    close_reader(tid);
    if !path.starts_with(b"/") {return None;}
    let s=STORES[0].try_lock()?;
    let generation=s.generation?;
    let id=s.tree.resolve(path).ok()?;
    if s.tree.nodes[id].kind!=FILE {return None;}
    *READERS.lock().get_mut(tid)?=Some(Handle{id,generation,offset:0});
    Some(0)
}

pub fn read_chunk(tid:usize,buf:&mut [u8;64])->Option<usize> {
    let s=STORES[0].try_lock()?;
    let mut readers=READERS.lock();
    let handle=readers.get_mut(tid)?.as_mut()?;
    if s.generation!=Some(handle.generation) {return None;}
    let size=s.tree.nodes[handle.id].size as usize;
    let n=(size.checked_sub(handle.offset)?).min(buf.len());
    buf[..n].copy_from_slice(&s.data[handle.id][handle.offset..handle.offset+n]);
    handle.offset+=n;
    Some(n)
}

// Case output always goes to the signed-in role's home root. An absolute
// shared source and a single validated home name cannot alias one another.
fn case_home() -> Result<spin::MutexGuard<'static,Store>> {
    let role=crate::shell::case_role().ok_or(&b"Login required"[..])?;
    let home=STORES[role].lock();
    if !cfg!(feature="notes-disk") || home.generation.is_none() || home.target!=role as u8+1 {
        return Err(b"Home disk offline");
    }
    Ok(home)
}

pub fn case_create(name:&[u8],write:impl FnOnce(&mut [u8])->Result<usize>)->Result<()> {
    let node=Node::named(0,name,FILE)?;
    let mut s=case_home()?;
    if s.tree.child(0,name).is_some(){return Err(b"Home name already exists");}
    let id=s.tree.vacant()?;
    let n=write(&mut s.stage[..LEGACY])?;
    if n>LEGACY {return Err(b"Too large for home");}
    if !crate::shell::signed_in(){return Err(b"Session expired");}
    s.change(id,node,Some(n))
}

pub fn case_read<T>(name:&[u8],read:impl FnOnce(&[u8])->Result<T>)->Result<T> {
    let s=case_home()?;
    let id=s.tree.child(0,name).ok_or(&b"Home file missing"[..])?;
    let node=s.tree.nodes[id];
    if node.kind!=FILE {return Err(b"Need a home file");}
    let data=&s.data[id][..node.size as usize];
    let digest:[u8;32]=Sha256::digest(data).into();
    if digest!=node.digest {return Err(b"Home digest mismatch");}
    read(data)
}

// DPM always addresses the operator's root. Never redirect via the shell's cwd.
// Only the console executor calls these functions, after checking the session.
pub(crate) fn app_home() -> Result<spin::MutexGuard<'static,Store>> {
    if !crate::shell::operator_active() {return Err(b"operator only: login");}
    let s=STORES[1].lock();
    if !cfg!(feature="notes-disk") || s.generation.is_none() || s.target!=2 {
        return Err(b"operator disk offline");
    }
    Ok(s)
}

impl Store {
    pub(crate) fn write_app(&mut self,path:&[u8],payload:Option<&[u8]>)->Result<()> {
        if !crate::shell::operator_active() || self.target!=2 || self.generation.is_none() {
            return Err(b"operator disk required");
        }
        let existing=self.tree.child(0,path);
        if let Some(i)=existing {
            if self.tree.nodes[i].kind!=FILE {return Err(b"name in use");}
        }
        if let Some(data)=payload {
            if data.len()>LEGACY {return Err(b"package too large");}
            let id=match existing {Some(i)=>i,None=>self.tree.vacant()?};
            let node=Node::named(0,path,FILE)?;
            self.stage[..data.len()].copy_from_slice(data);
            self.change(id,node,Some(data.len()))
        } else {
            let id=existing.ok_or(&b"not installed"[..])?;
            self.change(id,Node::EMPTY,None)
        }
    }
}

// SDK 2 transfers run on the desktop executor. No user-supplied volume,
// directory index or path traversal. Only a single shared root name is valid.
pub(crate) fn transfer(mode:u64,app:&[u8],buf:&mut [u8],len:usize)->Result<usize>{
    let (field,data)=buf.split_at_mut(24);
    if matches!(mode,7|8){
        let mut p=[0;19];
        let n=app.len();
        p[..n].copy_from_slice(app);
        p[n..n+4].copy_from_slice(b".cfg");
        let path=&p[..n+4];
        let mut s=app_home()?;
        if let Some(i)=s.tree.child(0,path){
            let size=s.tree.nodes[i].size as usize;
            if size<8 || size>264 || &s.data[i][..8]!=b"DTCFG002" {return Err(b"invalid settings");}
            if mode==8 {data[..size-8].copy_from_slice(&s.data[i][8..size]);return Ok(size-8);}
        } else if mode==8 {return Ok(0);}
        if len>256 {return Err(b"settings full");}
        let mut bytes=[0;264];
        bytes[..8].copy_from_slice(b"DTCFG002");
        bytes[8..8+len].copy_from_slice(&data[..len]);
        s.write_app(path,Some(&bytes[..8+len]))?;
        return Ok(len);
    }
    let mut s=STORES[0].lock();
    if s.generation.is_none(){return Err(b"shared offline");}
    if mode==3{
        let mut n=0;
        for node in &s.tree.nodes[1..] {
            if node.parent==0 && node.kind==FILE {
                data[n..n+25].fill(0);
                data[n..n+node.name().len()].copy_from_slice(node.name());
                n+=25;
            }
        }
        return Ok(n);
    }
    let name=field.split(|&b|b==0).next().unwrap_or_default();
    let node=Node::named(0,name,FILE)?;
    let existing=s.tree.child(0,name);
    if let Some(i)=existing {
        let current=s.tree.nodes[i];
        if current.kind!=FILE{return Err(b"folder");}
        if mode==4 {
            let n=current.size as usize;
            if n>data.len(){return Err(b"file too large");}
            data[..n].copy_from_slice(&s.data[i][..n]);
            return Ok(n);
        }
        if mode==5 {return Err(b"exists");}
    } else if mode!=5 {return Err(b"missing");}
    let id=match existing {Some(i)=>i,None=>s.tree.vacant()?};
    s.stage[..len].copy_from_slice(&data[..len]);
    s.change(id,node,Some(len))?;
    Ok(len)
}

// A completed download is a non-executable file in the shared Downloads
// directory. Never accept a remote filename or replace an existing entry.
pub fn download(body:&[u8])->Result<[u8;12]>{
    if !crate::shell::operator_active(){return Err(b"Login required");}
    let mut s=STORES[0].lock();
    if s.generation.is_none(){return Err(b"Shared disk offline");}
    if body.len()>(if s.dynamic {MAX}else{LEGACY}){return Err(b"File too large for disk");}
    let dir=match s.tree.child(0,b"Downloads"){
        Some(id) if s.tree.directory(id)=>id,
        Some(_)=>return Err(b"Downloads is a file"),
        None=>{
            let id=s.tree.vacant()?;
            s.change(id,Node::named(0,b"Downloads",DIR)?,None)?;
            id
        }
    };
    let mut name=*b"web-0000.bin";
    if body.iter().all(|b|matches!(b,9|10|13|32..=126)){name[9..].copy_from_slice(b"txt");}
    let id=s.tree.vacant()?;
    for mut number in 1..=N{
        for digit in name[4..8].iter_mut().rev(){*digit=b'0'+(number%10) as u8;number/=10;}
        if s.tree.child(dir,&name).is_some(){continue;}
        s.stage[..body.len()].copy_from_slice(body);
        s.change(id,Node::named(dir,&name,FILE)?,Some(body.len()))?;
        return Ok(name);
    }
    Err(b"Directory full")
}
