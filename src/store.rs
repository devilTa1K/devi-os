//! Graphical client of the same DPM operations used by the shell.
use crate::{canvas::Canvas,dpm::{self,Name,Row},shell,windows::Rect};
const INK:u32=0xf1f5fd;
const DIM:u32=0xa4b6cc;
const MINT:u32=0x62eed3;
const BASE:u32=0x09121f;
const PANEL:u32=0x203047;
const GOLD:u32=0xffcd75;
const CORAL:u32=0xff907d;

pub struct StoreUi {
    installed:bool, page:usize, query:[u8;15],len:usize,
    confirm:Name, until:u64, message:&'static [u8],
}
impl StoreUi {
    pub const fn new()->Self {
        Self{installed:false,page:0,query:[0;15],len:0,confirm:Name::EMPTY,until:0,message:b""}
    }
    fn changed(&mut self) {self.page=0;self.message=b"";self.confirm=Name::EMPTY;}
    pub fn key(&mut self,k:char) {
        if !shell::operator_active(){return;}
        match k {
            '\u{8}'=>self.len=self.len.saturating_sub(1),
            _ if self.len<15 && (k.is_ascii_alphanumeric() || k=='-')=>{
                self.query[self.len]=k.to_ascii_lowercase() as u8;
                self.len+=1;
            }
            _=>return,
        }
        self.changed();
    }
    fn rows(&self)->crate::tree::Result<([Option<Row>;4],usize)> {
        let mut rows=[None;4];
        let mut n=0;
        dpm::browse(|r|{
            if self.installed && r.installed==0 {return;}
            if self.len!=0 && !r.info.name.bytes().windows(self.len).any(|s|s==&self.query[..self.len]){return;}
            if n/4==self.page {rows[n%4]=Some(r);}
            n+=1;
        })?;
        Ok((rows,n))
    }
    pub fn press(&mut self,x:i32,y:i32)->bool {
        if !shell::operator_active(){return false;}
        if (55..91).contains(&y) {
            if (20..272).contains(&x){self.installed=x>=130;self.changed();}
            if (607..694).contains(&x){self.len=0;self.changed();}
            return false;
        }
        let Ok((rows,n))=self.rows() else{return false;};
        if (435..472).contains(&y) {
            if (487..583).contains(&x){self.page=self.page.saturating_sub(1);}
            if (594..695).contains(&x) && (self.page+1)*4<n {self.page+=1;}
            self.confirm=Name::EMPTY;self.message=b"";
            return false;
        }
        for (i,r) in rows.iter().enumerate(){
            let Some(r)=r else{continue;};
            if r.installed==u32::MAX {continue;}
            let v=136+74*i as i32;
            let name=r.info.name;
            let op:&[u8]=if Rect::new(576,v,106,34).has(x,y) {
                if r.installed==0 {b"install"} else {b"run"}
            } else if r.installed>0 && Rect::new(465,v,102,34).has(x,y) {
                if self.confirm!=name || crate::interrupts::ticks()>self.until {
                    self.confirm=name;self.until=crate::interrupts::ticks()+90;
                    self.message=b"Click Confirm to remove this app";
                    return false;
                }
                b"remove"
            } else if r.installed>0 && r.available>r.installed && Rect::new(355,v,101,34).has(x,y) {
                b"update"
            } else {continue;};
            self.confirm=Name::EMPTY;
            match dpm::act(op,name) {
                Ok(msg)=>{
                    self.message=msg;
                    if op==b"remove" && self.installed && self.page>0 && n==self.page*4+1 {self.page-=1;}
                    return op==b"run" && msg!=b"window opened";
                }
                Err(e)=>self.message=e,
            }
        }
        false
    }
    pub fn draw(&self,c:&mut Canvas,x:i32,y:i32){
        let button=|c:&mut Canvas,u:i32,v:i32,w:i32,label:&[u8],accent:u32|{
            c.round(x+u,y+v,w,34,8,accent);
            c.text(x+u+w/2-label.len() as i32*5,y+v+8,label,if accent==PANEL{INK}else{BASE});
        };
        if !shell::operator_active(){
            c.text(x+30,y+84,b"Operator session required",GOLD);
            c.text(x+30,y+119,b"Press Esc, run login, then return to Devil Store.",INK);
            return;
        }
        button(c,20,55,105,b"Browse",if self.installed{PANEL}else{MINT});
        button(c,130,55,142,b"Installed",if self.installed{MINT}else{PANEL});
        c.round(x+285,y+55,312,34,8,BASE);
        if self.len==0 {c.text(x+296,y+63,b"Type to filter apps",DIM);}
        else {c.text(x+296,y+63,&self.query[..self.len],INK);}
        button(c,607,55,87,b"Clear",PANEL);
        c.text(x+22,y+97,if dpm::synced(){b"LOCAL + SIGNED FEED   /   Sync complete   /   Operator home"}else{b"LOCAL CATALOG   /   Desktop + CLI   /   Operator home"},DIM);
        let (rows,n)=match self.rows(){Ok(v)=>v,Err(msg)=>{c.text(x+26,y+160,msg,GOLD);return;}};
        if n==0 {c.text(x+30,y+165,b"No matching apps",DIM);}
        for (i,r) in rows.iter().enumerate(){
            let Some(r)=r else {continue;};
            let v=136+74*i as i32;
            c.round(x+20,y+v-16,674,66,11,BASE);
            c.round(x+29,y+v-5,43,43,11,if r.installed>0{MINT}else{GOLD});
            c.text(x+46,y+v+7,&[r.info.name.bytes()[0].to_ascii_uppercase()],BASE);
            c.text(x+85,y+v-6,r.info.name.title(),INK);
            c.text(x+249,y+v-6,b"v",DIM);
            c.number(x+261,y+v-6,if r.installed>0 && r.installed!=u32::MAX{r.installed}else{r.info.version} as u64,MINT);
            let input=r.info.caps & crate::syscall::CAP_INPUT!=0;
            c.text(x+80,y+v+20,if r.info.caps==crate::syscall::CAP_DESKTOP {b"GUI + shared RW + clipboard"}else if r.info.caps==crate::syscall::CAP_GUI {b"Window + app document"}else if input {b"Print + keyboard"}else{b"Print only"},DIM);
            if r.installed==u32::MAX {c.text(x+405,y+v+8,b"Blocked: check package",CORAL);continue;}
            if r.installed>0 {
                if r.available>r.installed {button(c,355,v,101,b"Update",GOLD);}
                let pending=self.confirm==r.info.name && crate::interrupts::ticks()<=self.until;
                button(c,465,v,102,if pending{b"Confirm"}else{b"Remove"},if pending{CORAL}else{PANEL});
            }
            button(c,576,v,106,if r.installed==0 {b"Install"}else{b"Open"},MINT);
        }
        c.text(x+23,y+444,if self.confirm!=Name::EMPTY && self.until<crate::interrupts::ticks() {b"Removal cancelled"}else{self.message},GOLD);
        c.number(x+411,y+445,self.page as u64+1,INK);
        c.text(x+438,y+445,b"/",DIM);
        c.number(x+453,y+445,n.div_ceil(4).max(1) as u64,INK);
        button(c,487,435,96,b"Prev",PANEL);
        button(c,594,435,101,b"Next",PANEL);
    }
}
