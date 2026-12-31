//! Three independent tab slots. Only one WAN request can be in flight.
//! All state belongs to the operator session and is cleared by wan::disable.
use crate::{canvas::Canvas, page::{WIDTH,ROWS,PAGES}, shell, wan};
use spin::Mutex;
use crate::reader::ADDRESS;

const INK:u32=0xf1f5fd;
const DIM:u32=0xa4b6cc;
const MINT:u32=0x62eed3;
const BASE:u32=0x09121f;
const PANEL:u32=0x203047;
const WARN:u32=0xffcd75;
const LINES:usize=ROWS*PAGES;
const TABS:usize=3;
const N:usize=12;

#[derive(Clone,Copy,PartialEq)]
struct Address { buf:[u8;ADDRESS], len:usize }

impl Address {
    const EMPTY:Self=Self{buf:[0;ADDRESS],len:0};
    fn from(s:&[u8])->Self {
        let mut a=Self::EMPTY;
        a.len=s.len().min(ADDRESS);
        a.buf[..a.len].copy_from_slice(&s[..a.len]);
        a
    }
    fn bytes(&self)->&[u8] { &self.buf[..self.len] }
}

#[derive(Clone,Copy)]
struct Tab {
    addr:Address, pending:bool, verified:bool, find:bool, query:Address, offset:usize, bridge:bool, page:usize,
    text:[u8;WIDTH*LINES], size:usize, links:[Address;LINES],
    status:Address, history:[Address;N], used:usize, cursor:usize,
}
impl Tab {
    const EMPTY:Self=Self {
        addr:Address::EMPTY,pending:false,verified:false,find:false,query:Address::EMPTY,offset:0,bridge:false,page:0,
        text:[32;WIDTH*LINES],size:0,links:[Address::EMPTY;LINES],
        status:Address::EMPTY,history:[Address::EMPTY;N],used:0,cursor:0,
    };
    fn status(&mut self,s:&[u8]) { self.status=Address::from(s); }
    fn edited(&mut self) {
        if self.pending {wan::cancel();}
        self.find=false;
        self.offset=0;
        self.verified=false;
        self.pending=false;
        self.bridge=false;
        self.page=0;
        self.size=0;
        self.status=Address::EMPTY;
        self.links.fill(Address::EMPTY);
    }
    fn pages(&self)->usize {self.size.div_ceil(WIDTH*ROWS).max(1)}
    fn record(&mut self) {
        if self.used>0 && self.history[self.cursor].bytes()==self.addr.bytes() {return;}
        if self.used>0 { self.used=self.cursor+1; }
        if self.used==N { self.history.rotate_left(1); self.used-=1; }
        self.cursor=self.used;
        self.history[self.cursor]=self.addr;
        self.used+=1;
    }
    fn visit(&mut self,addr:Address,position:Option<usize>) {
        if self.pending || !shell::operator_active() {return;}
        self.edited();
        self.addr=addr;
        let (arg,bridge)=match crate::reader::route(addr.bytes(),false) {
            Ok(t)=>t, Err(e)=>{self.status(e);return;}
        };
        self.bridge=bridge;
        match wan::submit(if crate::reader::secure(addr.bytes()){b"https"}else{b"get"},&arg,true) {
            Ok(())=>{
                if let Some(i)=position {self.cursor=i;} else {self.record();}
                self.pending=true;
                self.status(b"Loading...");
            }
            Err(e)=>self.status(e),
        }
    }
    fn search(&mut self,prefix:u8) {
        let mut a=self.addr;
        if matches!(a.buf.first(),Some(b'?'|b'!')) && a.len>0 {
            a.buf[0]=prefix;
        } else {
            if a.len>=64 {self.status(b"Search limit: 63 characters");return;}
            a.buf.copy_within(..a.len,1);
            a.buf[0]=prefix;
            a.len+=1;
        }
        self.visit(a,None);
    }
    // Decode link records only on the helper channel. No fetched content
    // triggers navigation without an explicit click.
    fn preview(&mut self,bytes:&[u8]) {
        self.text.fill(b' ');
        self.size=0;
        for line in bytes.split(|&b|b==b'\n') {
            let mut dest=Address::EMPTY;
            let mut body=line;
            if let Some(record)=line.strip_prefix(&[30]) {
                if let Some(i)=record.iter().position(|&b|b==9) {
                    let target=&record[..i];
                    if target.len()<=64 && target.iter().all(|&v| matches!(v,32..=126))
                        && (target.starts_with(b"https://") || target.starts_with(b"link ")) {
                        dest=Address::from(target);
                        body=&record[i+1..];
                    }
                }
            }
            loop {
                if self.size>=self.text.len() {return;}
                let n=if body.len()<=WIDTH {body.len()} else {
                    body[..=WIDTH].iter().rposition(|&b|b==32).filter(|&n| n>0).unwrap_or(WIDTH)
                };
                self.links[self.size/WIDTH]=dest;
                self.text[self.size..self.size+n].copy_from_slice(&body[..n]);
                self.size+=WIDTH;
                body=body[n..].trim_ascii_start();
                if body.is_empty() {break;}
            }
        }
    }
    fn list(&mut self,items:&[Address],title:&[u8]) {
        self.edited();
        self.status(title);
        self.text.fill(32);
        for (i,&a) in items.iter().rev().enumerate() {
            self.links[i]=a;
            let n=a.len.min(WIDTH);
            self.text[self.size..self.size+n].copy_from_slice(&a.bytes()[..n]);
            self.size+=WIDTH;
        }
    }
}

struct Web { manager:bool, tabs:[Tab;TABS], active:usize, stars:[Address;N], count:usize }
static WEB:Mutex<Web>=Mutex::new(Web{manager:false,tabs:[Tab::EMPTY;TABS],active:0,stars:[Address::EMPTY;N],count:0});

pub fn clear() {
    let mut w=WEB.lock();
    for t in &mut w.tabs {
        t.edited(); t.query=Address::EMPTY; t.addr=Address::EMPTY; t.history.fill(Address::EMPTY);
        t.used=0; t.cursor=0; t.text.fill(32);
    }
    w.manager=false;w.stars.fill(Address::EMPTY); w.count=0; w.active=0;
}

pub fn finish(status:&[u8],bytes:&[u8]) {
    let mut w=WEB.lock();
    let Some(t)=w.tabs.iter_mut().find(|t|t.pending) else {return;};
    t.pending=false;
    if t.bridge && !status.starts_with(b"HTTP/") {t.status(b"Check web_bridge.py and WAN");}
    else {t.status(status);}
    if t.bridge {t.preview(bytes);} else {
        t.verified=crate::reader::secure(t.addr.bytes()) && status.starts_with(b"HTTP/");
        let base=t.addr;
        let links=&mut t.links;
        t.size=crate::page::render_links(bytes,&mut t.text,|row,target|{
            if let Some(url)=crate::reader::link(base.bytes(),target){links[row]=Address::from(&url);}
        });
    }
    t.page=0;
    crate::mouse::redraw();
}

pub fn key(c:char) {
    if !shell::operator_active() {return;}
    let mut w=WEB.lock();
    let i=w.active;
    let t=&mut w.tabs[i];
    if t.find {
        match c {
            '\n'=>{
                let q=t.query.bytes();
                if q.is_empty(){t.find=false;t.status(b"");return;}
                let at=t.text[..t.size].windows(q.len()).enumerate()
                    .filter(|(_,s)|s.eq_ignore_ascii_case(q))
                    .min_by_key(|(i,_)|(*i<t.offset,*i)).map(|(i,_)|i);
                if let Some(i)=at{t.page=i/(WIDTH*ROWS);t.offset=i+q.len();t.status(b"Found");}
                else{t.status(b"No match");}
            }
            '\u{8}'=>{t.query.len=t.query.len.saturating_sub(1);t.offset=0;}
            c if (c.is_ascii_graphic() || c==' ') && t.query.len<24=>{
                t.query.buf[t.query.len]=c as u8;t.query.len+=1;t.offset=0;
            }
            _=>{}
        }
        return;
    }
    match c {
        '\u{2191}'=>{t.page=t.page.saturating_sub(1);return;}
        '\u{2193}'=>{t.page=(t.page+1).min(t.pages()-1);return;}
        _=>{}
    }
    let n=t.addr.len;
    match c {
        '\n'=>t.visit(t.addr,None),
        '\u{8}' if n>0=>{t.edited();t.addr.len-=1; t.addr.buf[n-1]=0;}
        _ if (c.is_ascii_graphic() || c==' ') && n<ADDRESS=>{
            t.edited();t.addr.buf[n]=c as u8;t.addr.len+=1;
        }
        _=>{}
    }
}

const BUTTONS:[(i32,i32,&[u8]);9]=[
    (20,42,b"<"),(66,42,b">"),(112,78,b"Reload"),(194,68,b"Clear"),
    (266,60,b"Star"),(330,86,b"Saved"),(420,82,b"History"),(506,76,b"Wiki"),(586,86,b"Search"),
];

impl Web {
    fn click(&mut self,x:i32,y:i32) {
        if (46..76).contains(&y) && (20..668).contains(&x) {
            self.manager=false;
            self.active=((x-20)/216) as usize;
            if (x-20)%216>=184 {
                let t=&mut self.tabs[self.active];
                t.edited(); t.addr=Address::EMPTY;t.used=0;t.cursor=0;
                t.history.fill(Address::EMPTY);t.text.fill(32);
            }
            return;
        }
        let t=&mut self.tabs[self.active];
        if (456..493).contains(&y){
            match x{
                253..=326=>{self.manager=false;t.find=!t.find;t.query=Address::EMPTY;t.offset=0;}
                332..=438=>{
                    t.find=false;self.manager=true;
                    match crate::downloads::add(t.addr.bytes()){
                        Ok(())=>t.status(b"Download queued"),Err(e)=>t.status(e),
                    }
                }
                444..=538=>{t.find=false;self.manager=!self.manager;}
                544..=604=>t.page=t.page.saturating_sub(1),
                610..=672 if t.page+1<t.pages()=>t.page+=1,
                _=>{}
            }
            return;
        }
        if (80..112).contains(&y) {
            t.find=false;
            if (598..672).contains(&x){
                self.manager=false;
                if t.pending{t.edited();t.status(b"Stopped");}
                else{t.visit(t.addr,None);}
            }
            return;
        }
        if self.manager && (151..451).contains(&y){crate::downloads::click(x,y);return;}
        if (116..146).contains(&y) {
            if !(194..262).contains(&x){self.manager=false;}
            t.find=false;
            match BUTTONS.iter().position(|&(u,w,_)| (u..u+w).contains(&x)) {
                Some(0) if t.cursor>0=>t.visit(t.history[t.cursor-1],Some(t.cursor-1)),
                Some(1) if t.cursor+1<t.used=>t.visit(t.history[t.cursor+1],Some(t.cursor+1)),
                Some(2)=>t.visit(t.addr,None),
                Some(3)=>{t.edited();t.addr=Address::EMPTY;}
                Some(4) if t.addr.len>0=>{
                    if let Some(i)=self.stars[..self.count].iter().position(|a|a.bytes()==t.addr.bytes()){
                        self.stars[i..self.count].rotate_left(1);self.count-=1;
                        self.stars[self.count]=Address::EMPTY;t.status(b"Bookmark removed");
                    } else if self.count<N {
                        self.stars[self.count]=t.addr;self.count+=1;t.status(b"Saved for this session");
                    } else {t.status(b"12 saved - unstar one first");}
                }
                Some(5)=>t.list(&self.stars[..self.count],b"Saved / click an entry"),
                Some(6)=>{let h=t.history;t.list(&h[..t.used],b"History / click an entry");}
                Some(7)=>t.search(b'?'),
                Some(8)=>t.search(b'!'),
                _=>{}
            }
        } else if (157..445).contains(&y) && (26..666).contains(&x) {
            let a=t.links[t.page*ROWS+(y-157) as usize/18];
            if a.len>0 { t.visit(a,None); }
        }
    }
}

pub fn press(x:i32,y:i32) {
    if shell::operator_active() {WEB.lock().click(x,y);}
}

pub fn draw(c:&mut Canvas,x:i32,y:i32) {
    if !shell::operator_active() {
        c.text(x+24,y+70,b"Sign in as operator in Terminal, then run wan on.",WARN);
        c.text(x+24,y+100,b"Direct HTTPS is native. Search uses web_bridge.py.",DIM);
        return;
    }
    let w=WEB.lock();
    for (i,t) in w.tabs.iter().enumerate() {
        let u=x+20+i as i32*216;
        let active=i==w.active;
        c.round(u,y+46,212,30,6,if active {PANEL} else {BASE});
        c.number(u+9,y+52,i as u64+1,MINT);
        let name=t.addr.bytes().strip_prefix(b"https://").unwrap_or(t.addr.bytes());
        c.text(u+30,y+52,if name.is_empty(){b"New tab"}else{&name[..name.len().min(15)]},if active{INK}else{DIM});
        c.text(u+191,y+52,b"x",DIM);
    }
    let t=&w.tabs[w.active];
    c.round(x+20,y+80,570,32,6,BASE);
    let a=t.addr.bytes();
    let visible=&a[a.len().saturating_sub(55)..];
    if a.is_empty(){c.text(x+30,y+87,b"https://site/path   |   Words + Wiki or Search",DIM);}
    else{c.text(x+30,y+87,visible,INK);}
    c.fill(x+29+visible.len() as i32*10,y+87,2,18,MINT);
    c.round(x+598,y+80,74,32,7,MINT);
    c.text(x+613,y+87,if t.pending{b"Stop"}else{b" Go"},BASE);
    for (dx,width,label) in BUTTONS {
        c.round(x+dx,y+116,width,30,6,PANEL);
        c.text(x+dx+width/2-label.len() as i32*5,y+122,label,INK);
    }
    if w.manager{crate::downloads::draw(c,x,y);}else{
    c.round(x+20,y+151,652,299,8,BASE);
    for row in 0..ROWS {
        let i=t.page*ROWS+row;
        let start=i*WIDTH;
        if start>=t.size {break;}
        c.text(x+26,y+157+row as i32*18,&t.text[start..start+WIDTH],if t.links[i].len>0{MINT}else{INK});
    }
        if t.find && t.offset>=t.query.len && t.query.len!=0 {
            let pos=t.offset-t.query.len;
            if pos/(WIDTH*ROWS)==t.page {
                c.fill(x+26+(pos%WIDTH) as i32*10,y+173+((pos/WIDTH)%ROWS) as i32*18,
                    (t.query.len.min(WIDTH-pos%WIDTH)*10) as i32,2,WARN);
            }
        }
    }
    if t.find {
        c.text(x+24,y+459,t.query.bytes(),MINT);
        c.text(x+24,y+484,if t.status.bytes()==b"No match"{b"No match"}else{b"Enter for next"},DIM);
    }else{
        c.text(x+24,y+459,&t.status.bytes()[..t.status.len.min(22)],MINT);
        let label:&[u8]=if w.manager{b"Shared / Downloads"}else if t.bridge {b"Host TLS / local HTTP"}
            else if t.verified {b"Native TLS 1.2"}else if crate::reader::secure(t.addr.bytes()){b"HTTPS / not verified"}
            else{b"HTTP / unencrypted"};
        c.text(x+24,y+484,label,if t.verified && !w.manager {MINT}else{WARN});
    }
    for (dx,width,label) in [(253,74,&b"Find"[..]),(332,106,b"Download"),(444,94,if w.manager{b"Page"}else{b"Files"}),(544,60,b"<"),(610,62,b">")]{
        c.round(x+dx,y+456,width,34,6,if dx==253 && t.find || dx==444 && w.manager{MINT}else{PANEL});
        c.text(x+dx+width/2-label.len() as i32*5,y+464,label,if dx==253 && t.find || dx==444 && w.manager{BASE}else{INK});
    }
    if !w.manager{
        c.number(x+573,y+493,t.page as u64+1,INK);
        c.text(x+593,y+493,b"/",DIM);
        c.number(x+613,y+493,t.pages() as u64,INK);
    }
}

#[test]
fn navigation_and_isolation() {
    clear();
    for c in "rust".chars(){key(c);}
    press(530,130);
    press(250,55);
    finish(b"HTTP/1.0 200 OK",b"\x1ehttps://example.com\tExample");
    {
        let w=WEB.lock();
        assert_eq!(w.active,1);
        assert_eq!(w.tabs[1].size,0);
        assert_eq!(w.tabs[0].addr.bytes(),b"?rust");
    }
    press(60,55); press(40,160);
    finish(b"HTTP/1.0 200 OK",b"example");
    assert_eq!(WEB.lock().tabs[0].addr.bytes(),b"https://example.com");
    press(280,130);
    press(25,130);
    finish(b"HTTP/1.0 200 OK",b"back");
    assert_eq!(WEB.lock().tabs[0].addr.bytes(),b"?rust");
    press(75,130);
    key('x');
    finish(b"HTTP/1.0 200 OK",b"stale");
    assert_eq!(WEB.lock().tabs[0].size,0);
    press(340,130);
    press(40,160);
    assert_eq!(WEB.lock().tabs[0].addr.bytes(),b"https://example.com");
    clear();
    let w=WEB.lock();
    assert_eq!(w.count,0);
    assert!(w.tabs.iter().all(|t|t.used==0 && !t.pending && t.size==0));
}

#[test]
fn wrapped_links_and_bounded_history() {
    let mut t=Tab::EMPTY;
    t.preview(b"\x1ehttps://example.org\tThis title is deliberately long enough that its last words must wrap together");
    assert_eq!(t.links[1].bytes(),b"https://example.org");
    for i in 0..30 {t.addr=Address::from(&[b'A'+i]);t.record();}
    assert_eq!(t.used,N);
    t.cursor=3;
    t.addr=Address::from(b"new");
    t.record();
    assert_eq!(t.used,5);
}

#[test]
fn native_navigation_and_find(){
    clear();
    for c in "https://host.qemu:8443/a".chars(){key(c);}
    key('\n');
    finish(b"HTTP/1.1 200 OK",br#"<p>Test</p><a href="/b">Link</a>"#);
    {
        let w=WEB.lock();
        assert!(w.tabs[0].verified && !w.tabs[0].bridge);
        assert_eq!(w.tabs[0].links[1].bytes(),b"https://host.qemu:8443/b");
    }
    press(280,470);
    for c in "link\n".chars(){key(c);}
    assert_eq!(WEB.lock().tabs[0].offset,68);
    press(280,470);
    press(60,180);
    assert!(WEB.lock().tabs[0].pending);
    press(630,90);
    assert!(!WEB.lock().tabs[0].pending);
    assert!(!WEB.lock().tabs[0].verified);
    clear();
}
