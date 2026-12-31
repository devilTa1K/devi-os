//! The address and reading position belong to the operator session.
use crate::{canvas::Canvas, page::{WIDTH,ROWS,PAGES}, shell, wan};
use spin::Mutex;

const INK:u32=0xf1f5fd;
const DIM:u32=0xa4b6cc;
const MINT:u32=0x62eed3;
const BASE:u32=0x09121f;
const WARN:u32=0xffcd75;

struct Web {
    pending:bool, bridge:bool,
    address:[u8;64], len:usize, page:usize,
    text:[u8;WIDTH*ROWS*PAGES], size:usize,
    status:[u8;64], count:usize,
}

static WEB:Mutex<Web>=Mutex::new(Web {
    pending:false, bridge:false,
    address:[0;64],len:0,page:0,text:[0;WIDTH*ROWS*PAGES],size:0,status:[0;64],count:0,
});

impl Web {
    fn status(&mut self,msg:&[u8]) {
        self.count=msg.len().min(64);
        self.status[..self.count].copy_from_slice(&msg[..self.count]);
    }
    fn edited(&mut self) {
        self.pending=false;
        self.bridge=false;
        self.page=0;
        self.size=0;
        self.count=0;
    }
    fn pages(&self)->usize {self.size.div_ceil(WIDTH*ROWS).max(1)}
    fn visit(&mut self, search:bool) {
        if !shell::operator_active() {return;}
        if self.pending {return;}
        self.edited();
        let (arg, bridge)=match crate::reader::route(&self.address[..self.len],search) {
            Ok(target)=>target,
            Err(message)=>{self.status(message);return;}
        };
        self.bridge=bridge;
        match wan::submit(b"get", &arg,true) {
            Ok(())=>{self.pending=true; self.size=0; self.page=0; self.status(b"Loading...");}
            Err(message)=>self.status(message),
        }
    }
}

pub fn clear() {
    let mut w=WEB.lock();
    w.edited();
    w.address.fill(0);
    w.len=0;
    w.page=0;
    w.size=0;
    w.count=0;
    w.text.fill(0);
    w.status.fill(0);
}

pub fn finish(status:&[u8], bytes:&[u8]) {
    let mut w=WEB.lock();
    if !w.pending {return;}
    w.pending=false;
    if w.bridge && !status.starts_with(b"HTTP/") {
        w.status(b"Check web_bridge.py and WAN");
    } else { w.status(status); }
    w.size=crate::page::render(bytes,&mut w.text);
    w.page=0;
    crate::mouse::redraw();
}

pub fn key(c:char) {
    if !shell::operator_active() {return;}
    let mut w=WEB.lock();
    let n=w.len;
    match c {
        '\n'=>w.visit(false),
        '\u{8}' if n>0=>{w.edited(); w.len-=1;},
        _ if (c.is_ascii_graphic() || c==' ') && n<64=>{
            w.edited();
            w.address[n]=c as u8;
            w.len+=1;
        }
        _=>{}
    }
}

pub fn press(x:i32,y:i32) {
    if !shell::operator_active() {return;}
    let mut w=WEB.lock();
    match (x,y) {
        (571..=672,99..=132)=>w.visit(false),
        (435..=556,99..=132)=>w.visit(true),
        (22..=124,99..=132)=>{w.edited(); w.len=0;},
        (404..=523,456..=491)=>w.page=w.page.saturating_sub(1),
        (540..=663,456..=491) if w.page+1<w.pages()=>w.page+=1,
        _=>{}
    }
}

pub fn draw(c:&mut Canvas,x:i32,y:i32) {
    if !shell::operator_active() {
        c.text(x+24,y+70,b"Sign in as operator in Terminal, then run wan on.",WARN);
        c.text(x+24,y+100,b"Esc opens Terminal. HTTPS needs web_bridge.py.",DIM);
        return;
    }
    let w=WEB.lock();
    c.round(x+20,y+52,652,38,6,BASE);
    if w.len==0 {c.text(x+26,y+62,b"Host or https://... + Go    |    Words + Search (Wikipedia)",DIM);}
    else {c.text(x+26,y+62,&w.address[..w.len],INK);}
    c.fill(x+26+w.len as i32*10,y+62,2,18,MINT);
    c.round(x+22,y+99,102,33,7,0x203047);
    c.text(x+48,y+106,b"Clear",INK);
    let label:&[u8]=if w.bridge { b"Host TLS / local HTTP" } else { b"HTTP / unencrypted" };
    c.text(x+145,y+106,label,WARN);
    c.round(x+435,y+99,121,33,7,0x203047);
    c.text(x+465,y+106,b"Search",INK);
    c.round(x+571,y+99,101,33,7,MINT);
    c.text(x+607,y+106,b"Go",BASE);
    c.round(x+20,y+143,652,302,8,BASE);
    for row in 0..ROWS {
        let start=(w.page*ROWS+row)*WIDTH;
        if start>=w.size {break;}
        c.text(x+26,y+150+row as i32*18,&w.text[start..start+WIDTH],INK);
    }
    c.text(x+24,y+461,&w.status[..w.count.min(35)],MINT);
    c.text(x+24,y+486,b"Page",DIM);
    c.number(x+84,y+486,w.page as u64+1,INK);
    c.text(x+112,y+486,b"of",DIM);
    c.number(x+147,y+486,w.pages() as u64,INK);
    for (dx,label) in [(404,&b"Previous"[..]),(540,b"Next")] {
        c.round(x+dx,y+456,119,35,7,0x203047);
        c.text(x+dx+18,y+465,label,INK);
    }
}
