//! Shared Files window. A stale editor never overwrites a newer shell write.
use super::{Store, STORES};
use crate::{canvas::Canvas, tree::*};

const INK:u32 = 0xf1f5fd;
const MINT:u32 = 0x62eed3;
const MUTED:u32 = 0xa4b6cc;
const PANEL:u32 = 0x203047;
const DARK:u32 = 0x09121f;
const ROWS:usize = 9;

#[derive(PartialEq, Clone, Copy)]
enum Mode { Browse, Name(u8), Edit }

pub struct Browser {
    dir:usize, page:usize, mode:Mode, file:usize, version:u64,
    buf:[u8;MAX], len:usize, caret:usize, dirty:bool,
    status:&'static [u8],
}

impl Browser {
    pub const fn new() -> Self {
        Self { dir:0,page:0,mode:Mode::Browse,file:0,version:0,
            buf:[0;MAX],len:0,caret:0,dirty:false,status:b"" }
    }

    pub fn dirty(&self)->bool {self.dirty}

    pub fn close(&mut self) -> bool {
        if self.dirty { self.status=b"Save or discard first"; return false; }
        self.mode=Mode::Browse;
        self.status=b"";
        true
    }

    fn entries(s:&Store, dir:usize) -> impl Iterator<Item=usize> + '_ {
        (1..N).filter(move |&id| {
            let n=s.tree.nodes[id];
            n.kind!=0 && n.parent as usize==dir
        })
    }

    fn open(&mut self, s:&Store, id:usize) {
        self.status=b"";
        if s.tree.directory(id) { self.dir=id; self.page=0; return; }
        let bytes=&s.data[id][..s.tree.nodes[id].size as usize];
        if bytes.iter().any(|&b| b!=10 && !(32..127).contains(&b)) {
            self.status=b"Binary file - use dump in Terminal";
            return;
        }
        self.buf[..bytes.len()].copy_from_slice(bytes);
        self.len=bytes.len();
        self.caret=self.len;
        self.mode=Mode::Edit;
        self.file=id;
        self.dirty=false;
    }

    fn action(&mut self, button:usize) -> Result<()> {
        let mut s=STORES[0].lock();
        let generation=s.generation.ok_or(&b"Shared volume offline"[..])?;
        if button==1 && self.mode!=Mode::Browse {
            self.dirty=false;
            self.close();
            self.dir=0;
            self.page=0;
            return Ok(());
        }
        if generation!=self.version {
            if self.mode!=Mode::Browse { return Err(b"Disk changed - discard and reopen"); }
            self.dir=0;
            self.page=0;
            self.version=generation;
            return Err(b"Shared files refreshed");
        }
        self.status=b"";
        match self.mode {
            Mode::Browse => match button {
                0 => { self.dir=s.tree.nodes[self.dir].parent as usize; self.page=0; }
                1|2 => {
                    self.mode=Mode::Name(if button==1 {FILE} else {DIR});
                    self.len=0;
                    self.caret=0;
                }
                3 => self.page=self.page.saturating_sub(1),
                4 if Self::entries(&s,self.dir).count()>(self.page+1)*ROWS => self.page+=1,
                5..=13 => {
                    if let Some(id)=Self::entries(&s,self.dir).nth(self.page*ROWS+button-5) {
                        self.open(&s,id);
                    }
                }
                _=>{}
            },
            Mode::Name(kind) if button==0 => {
                let name=&self.buf[..self.len];
                let node=Node::named(self.dir,name,kind)?;
                if s.tree.child(self.dir,name).is_some() { return Err(b"Name already exists"); }
                let id=s.tree.vacant()?;
                s.change(id,node,(kind==FILE).then_some(0))?;
                self.version=s.generation.unwrap();
                self.dirty=false;
                self.mode=Mode::Browse;
                self.open(&s,id);
                self.status=b"Created";
            }
            Mode::Edit => match button {
                0 => {
                    if self.dirty {
                        let node=s.tree.nodes[self.file];
                        s.stage[..self.len].copy_from_slice(&self.buf[..self.len]);
                        s.change(self.file,node,Some(self.len))?;
                        self.version=s.generation.unwrap();
                        self.dirty=false;
                    }
                    self.status=b"Saved";
                }
                2 => self.caret=self.caret.saturating_sub(1),
                3 => self.caret=(self.caret+1).min(self.len),
                4 => self.caret=self.len,
                _ => {}
            },
            _=>{}
        }
        Ok(())
    }

    fn click(&mut self, button:usize) {
        if let Err(e)=self.action(button) { self.status=e; }
    }

    pub fn press(&mut self,x:i32,y:i32) {
        if (18..628).contains(&x) && (55..89).contains(&y) {
            self.click(((x-18)/122) as usize);
        } else if self.mode==Mode::Browse && (18..628).contains(&x) && (126..432).contains(&y) {
            self.click(5+((y-126)/34) as usize);
        }
    }

    pub fn key(&mut self,c:char) {
        if self.mode==Mode::Browse {
            match c {
                '1'..='9'=>self.click(5+(c as usize-'1' as usize)),
                'u'|'\u{8}'=>self.click(0), 'n'=>self.click(1),'d'=>self.click(2),
                '['=>self.click(3),']'=>self.click(4),_=>{}
            }
            return;
        }
        if c=='\n' && self.mode!=Mode::Edit { self.click(0); return; }
        if c=='\t' { self.click(0); return; }
        self.status=b"";
        if c=='\u{8}' && self.caret>0 {
            self.buf.copy_within(self.caret..self.len,self.caret-1);
            self.len-=1;
            self.caret-=1;
            self.dirty=true;
        } else if c=='\n' || c==' ' || c.is_ascii_graphic() {
            let limit=if self.mode==Mode::Edit {MAX} else {24};
            if self.len>=limit { self.status=b"Length limit"; return; }
            self.buf.copy_within(self.caret..self.len,self.caret+1);
            self.buf[self.caret]=c as u8;
            self.len+=1;
            self.caret+=1;
            self.dirty=true;
        }
    }

    pub fn draw(&mut self,c:&mut Canvas,x:i32,y:i32) {
        let s=STORES[0].lock();
        let Some(generation)=s.generation else { c.text(x+25,y+80,b"Shared volume offline",MUTED); return; };
        if self.mode==Mode::Browse && self.version!=generation {
            self.dir=0; self.page=0; self.version=generation;
        }
        let labels:[&[u8];5]=match self.mode {
            Mode::Browse=>[b"Up",b"New file",b"New folder",b"Previous",b"Next"],
            Mode::Name(_)=>[b"Create",b"Cancel",b"",b"",b""],
            Mode::Edit=>[b"Save",if self.dirty {b"Discard"} else {b"Back"},b"Left",b"Right",b"End"],
        };
        for (i,label) in labels.iter().enumerate() {
            if label.is_empty() { continue; }
            let u=x+18+i as i32*122;
            c.round(u,y+55,116,34,7,if i==0 {MINT} else {PANEL});
            c.text(u+58-label.len() as i32*5,y+63,label,if i==0 {DARK} else {INK});
        }
        match self.mode {
            Mode::Browse=>{
                c.text(x+23,y+99,b"SHARED /",MINT);
                c.text(x+113,y+99,s.tree.nodes[self.dir].name(),INK);
                c.text(x+505,y+99,b"Page",MUTED);
                c.number(x+562,y+99,(self.page+1) as u64,INK);
                let mut empty=true;
                for (i,id) in Self::entries(&s,self.dir).skip(self.page*ROWS).take(ROWS).enumerate() {
                    empty=false;
                    let n=s.tree.nodes[id];
                    let v=y+126+34*i as i32;
                    c.round(x+18,v,604,31,6,if i%2==0 {PANEL} else {DARK});
                    c.number(x+29,v+6,i as u64+1,MUTED);
                    c.text(x+59,v+6,if n.kind==DIR {b"DIR"} else {b"FILE"},MINT);
                    c.text(x+123,v+6,n.name(),INK);
                    if n.kind==FILE {
                        c.number(x+491,v+6,n.size as u64,INK);
                        c.text(x+552,v+6,b"bytes",MUTED);
                    }
                }
                if empty { c.text(x+28,y+151,b"Empty folder. Create a file or folder above.",MUTED); }
            }
            Mode::Name(kind)=>{
                c.text(x+26,y+126,if kind==DIR {b"Folder name"} else {b"File name"},MINT);
                c.round(x+20,y+162,600,50,8,DARK);
                c.text(x+32,y+178,&self.buf[..self.len],INK);
                c.fill(x+32+self.len as i32*10,y+178,2,18,MINT);
                c.text(x+26,y+232,b"Use letters, digits, dots, underscores or hyphens.",MUTED);
            }
            Mode::Edit=>{
                c.text(x+23,y+99,b"SHARED",MINT);
                c.text(x+103,y+99,s.tree.nodes[self.file].name(),INK);
                if self.dirty { c.text(x+370,y+99,b"Modified",0xffcd75); }
                c.number(x+492,y+99,self.len as u64,INK);
                c.text(x+552,y+99,b"bytes",MUTED);
                c.round(x+18,y+126,604,307,8,DARK);
                // Keep the caret in view, including after a final newline.
                let mut starts=[0usize;16];
                let (mut row,mut col)=(0,0);
                for (i,&b) in self.buf[..self.caret].iter().enumerate() {
                    col+=1;
                    if col==58 || b==10 {row+=1; col=0; starts[row%16]=i+1;}
                }
                let first=row.saturating_sub(15);
                let (mut line,mut column)=(0i32,0i32);
                for b in &self.buf[starts[first%16]..self.len] {
                    if line==16 {break;}
                    if *b!=10 {c.text(x+29+column*10,y+136+line*18,core::slice::from_ref(b),INK);}
                    column+=1;
                    if column==58 || *b==10 { line+=1; column=0; }
                }
                c.fill(x+29+col*10,y+136+(row-first) as i32*18,2,18,MINT);
            }
        }
        c.text(x+25,y+447,self.status,MINT);
    }
}
