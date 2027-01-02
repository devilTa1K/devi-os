//! Single-CPU desktop compositor. Only executor tasks touch UI state.
//! Interrupts publish events and console cells, never take the UI locks.
use crate::{canvas::{Canvas,Color,blend}, windows::*, pointer::Motion, video::{self,W,H}};
use crossbeam_queue::ArrayQueue;
use spin::Mutex;

const INK:Color=0xf1f5fd;
const MUTED:Color=0xa4b6cc;
const SURFACE:Color=0x121e30;
const PANEL:Color=0x203047;
const MINT:Color=0x62eed3;
const ACCENT:[Color;COUNT]=[MINT,0x89bbff,0xffcd75,0xff907d,0xb4a1ff,0x67dfaf,0xf7bb67,0x90dfed,0x9ed49b,0xffb78c,0xff99bd,0x61dbed,0x78dfff,0xf3a6d4,0xa1e5a4,0xffcb70];
const NAME:[&[u8];COUNT]=[b"Workspace",b"Terminal",b"Notes",b"Calculator",b"System",b"Audit",b"Files",b"Settings",b"Web",b"Devil Store",b"Media",b"SOC",b"",b"",b"",b""];

fn title(c:&mut Canvas,x:i32,y:i32,id:usize,col:Color){
    if id>=APP {c.text(x,y,crate::appwin::name(id).title(),col);}
    else {c.text(x,y,NAME[id],col);}
}
const KEYS:&[u8;18]=b"C%</789*456-123+0=";
static FRAME:Mutex<Canvas>=Mutex::new(Canvas([0;W*H]));
use crate::files::browser::Browser;
static BROWSER:Mutex<Browser>=Mutex::new(Browser::new());
static UI:Mutex<Ui>=Mutex::new(Ui::new());

fn wallpaper(c:&mut Canvas) {
    // Twilight sky with a setting sun and layered ridgelines.
    for y in 0..554 {
        let color=if y<360 {blend(0x09162e,0x325475,y*256/360)}
            else {blend(0x325475,0xeb9b84,(y-360)*256/194)};
        c.fill(0,y as i32,1024,1,color);
    }
    let mut seed=7123u32;
    for _ in 0..132 {
        seed=seed.wrapping_mul(1664525).wrapping_add(1013904223);
        let x=(seed%1024) as i32;
        let y=((seed>>16)%318) as i32;
        c.fill(x,y,1+(seed&1) as i32,1,0x9fb9cc);
    }
    c.round(756,245,174,174,87,0xffc598);
    for y in (340..419).step_by(9) { c.fill(744,y,200,2,0x496381); }
    // Each layer covers the next row below it, including the bottom edge.
    for (points,color) in [
        ([416,369,413,334,470,403,458,353,412,456,408,461,416,383,411,352,401],0x354768),
        ([414,435,384,458,486,452,495,486,508,457,416,483,516,454,502,446,387],0x233957),
        ([477,498,531,476,534,562,517,578,557,591,545,575,527,512,465,509,453],0x162a44),
        ([518,572,602,558,624,588,639,617,656,610,654,609,584,558,601,546,521],0x0b192c),
    ] {
        // Fill horizontal spans, not hundreds of single-pixel column loops.
        for k in 0..16 {
            let a:i32=points[k];
            let b:i32=points[k+1];
            let x=k as i32*64;
            let bottom=a.max(b);
            c.fill(x,bottom,64,768-bottom,color);
            for y in a.min(b)..bottom {
                let span=1+((y-a.min(b))*64)/(a-b).abs();
                c.fill(if a<b {x} else {x+64-span},y,span,1,color);
            }
        }
    }
}

fn icon(c:&mut Canvas,id:usize,x:i32,y:i32) {
    let col=ACCENT[id];
    c.round(x,y,42,42,11,col);
    let dark=0x112139;
    match id {
        HOME => for a in [10,23] { for b in [10,23] { c.round(x+a,y+b,9,9,2,dark); } },
        TERM => {
            c.line(x+9,y+13,x+17,y+21,dark); c.line(x+17,y+21,x+9,y+29,dark);
            c.fill(x+21,y+28,12,2,dark);
        }
        NOTES => {
            c.round(x+11,y+8,21,26,3,dark);
            for v in [14,20,26] {c.fill(x+15,y+v,if v==26 {7} else {13},2,col);}
        }
        CALC => {
            c.fill(x+8,y+13,10,2,dark); c.fill(x+12,y+9,2,10,dark);
            c.fill(x+24,y+13,10,2,dark);
            c.line(x+9,y+24,x+16,y+31,dark); c.line(x+9,y+31,x+16,y+24,dark);
            c.fill(x+24,y+25,10,2,dark); c.fill(x+24,y+30,10,2,dark);
        }
        SYSTEM => for (i,h) in [9,18,13,24].iter().enumerate() {
            c.round(x+9+i as i32*7,y+33-*h,4,*h,2,dark);
        },
        SOC => {
            c.round(x+6,y+7,30,28,14,dark);
            c.round(x+9,y+10,24,22,11,col);
            c.round(x+16,y+16,10,10,5,dark);
            c.line(x+21,y+21,x+33,y+9,dark);
        }
        MEDIA => for i in 0..16 {c.fill(x+15+i,y+11+i*2/3,1,21-2*(i*2/3),dark);},
        STORE => {
            c.round(x+8,y+14,26,21,5,dark);
            c.round(x+14,y+6,14,15,7,dark);
            c.round(x+17,y+9,8,6,3,col);
            c.fill(x+15,y+23,12,2,col);
            c.fill(x+20,y+18,2,12,col);
        }
        WEB => {
            c.round(x+7,y+7,28,28,14,dark);
            c.round(x+10,y+10,22,22,11,col);
            c.round(x+15,y+8,12,26,6,dark);
            c.round(x+17,y+10,8,22,4,col);
            for v in [16,25] {c.fill(x+9,y+v,24,2,dark);}
        }
        FILES => {
            c.round(x+7,y+10,14,9,3,dark);
            c.round(x+7,y+14,28,18,3,dark);
            c.fill(x+10,y+18,22,2,col);
        }
        SETTINGS => for (i,dx) in [12,26,17].iter().enumerate() {
            let v=y+12+i as i32*9;
            c.fill(x+8,v,26,2,dark);
            c.round(x+*dx,v-3,7,8,3,dark);
        },
        _ => {
            c.round(x+9,y+9,24,21,6,dark);
            for i in 0..6 { c.fill(x+11+i*2,y+29+i,20-i*4,1,dark); }
            c.line(x+14,y+20,x+18,y+24,col); c.line(x+18,y+24,x+27,y+15,col);
        }
    }
}

struct Ui {
    shield:bool, capture:Option<usize>, windows:Windows, store:crate::store::StoreUi,
    panel:u8, confirm:u8, deadline:u64, date:Option<crate::calendar::Date>,
    light:bool, wallpaper:u8, custom:u32, hex:[u8;6], digits:Option<usize>,
    plain:bool, fast:bool, bright:bool, tasks:bool, first:usize,
    x:i32, y:i32, buttons:u8,
    slot:u8, note:[u8;64], len:usize, dirty:bool, notice:&'static [u8],
    expression:[u8;28], count:usize, result:bool, error:bool,
}
impl Ui {
    const fn new()->Self {
        Self{shield:false,capture:None,windows:Windows::new(),store:crate::store::StoreUi::new(),panel:0,confirm:0,deadline:0,date:None,light:false,wallpaper:0,custom:0,hex:[0;6],digits:None,plain:false,fast:false,bright:false,tasks:false,first:0,x:512,y:384,buttons:0,slot:0,note:[0;64],len:0,
            dirty:false,notice:b"",expression:[0;28],count:0,result:false,error:false}
    }

    fn load_note(&mut self,id:u8) {
        self.slot=id;
        self.note=[0;64];
        self.note[0]=id+b'1';
        self.len=crate::services::read(&mut self.note).unwrap_or(0);
        self.dirty=false;
        self.notice=b"";
        crate::audit::record(crate::audit::SERVICE,0,9);
    }

    fn save(&mut self) {
        let mut packet=[0;64];
        packet[0]=b'1'+self.slot;
        packet[1..1+self.len].copy_from_slice(&self.note[..self.len]);
        let ok=x86_64::instructions::interrupts::without_interrupts(||
            crate::services::write(&packet[..1+self.len]).is_some());
        if ok {
            crate::audit::record(crate::audit::SERVICE,0,10);
            self.dirty=false;
            self.notice=if cfg!(feature="notes-disk") { b"Saved on disk" } else { b"Saved in RAM" };
        } else { self.notice=crate::services::status(); }
    }

    fn launch(&mut self,id:usize) {
        self.panel=0;self.confirm=0;
        if id==NOTES && !self.dirty {self.load_note(self.slot);}
        self.windows.raise(id);
    }

    fn calc(&mut self,b:u8) {
        self.error=false;
        match b {
            b'C' | b'c' => { self.count=0; self.result=false; }
            b'<' | 8 => { self.count=self.count.saturating_sub(1); self.result=false; }
            b'=' | 10 => {
                if let Some(n)=crate::math::calculate(&self.expression[..self.count]) {
                    let mut tmp=[0;20];
                    let digits=crate::math::decimal(n,&mut tmp);
                    self.count=digits.len();
                    self.expression[..self.count].copy_from_slice(digits);
                    self.result=true;
                } else { self.error=true; }
            }
            b'0'..=b'9'|b'+'|b'-'|b'*'|b'/'|b'%' => {
                if self.result && b.is_ascii_digit() { self.count=0; }
                self.result=false;
                if self.count<self.expression.len() {
                    self.expression[self.count]=b;
                    self.count+=1;
                }
            }
            _=>{}
        }
    }

    fn key(&mut self,c:char)->bool {
        self.panel=0;self.confirm=0;
        if c=='\u{1b}' {
            let terminal=self.windows.focus()==Some(TERM);
            self.windows.end();
            self.launch(TERM);
            return !terminal;
        }
        if self.windows.focus()==Some(SETTINGS) {
            if let Some(n)=self.digits {
                match c {
                    '\u{8}'=>self.digits=Some(n.saturating_sub(1)),
                    '\n' if n==6=>{
                        if let Ok(rgb)=u32::from_str_radix(core::str::from_utf8(&self.hex).unwrap_or(""),16) {
                            self.custom=rgb; self.wallpaper=3; self.plain=false;
                        }
                        self.digits=None;
                    }
                    ' '=>self.digits=None,
                    _ if n<6 && c.is_ascii_hexdigit()=>{self.hex[n]=c as u8;self.digits=Some(n+1);}
                    _=>{}
                }
                return true;
            }
            if c=='#' || c=='g' {self.digits=Some(0);return true;}
        }
        match self.windows.focus() {
            Some(TERM)=>return false,
            Some(id) if id>=APP=>crate::appwin::send(id,1|((c as u64)<<8)),
            Some(SOC)=>crate::soc::key(c),
            Some(MEDIA)=>crate::media::key(c),
            Some(STORE)=>self.store.key(c),
            Some(WEB)=>crate::web::key(c),
            Some(FILES)=>BROWSER.lock().key(c),
            Some(SETTINGS) if matches!(c,'1'..='5')=>self.setting(c as usize-'1' as usize),
            Some(CALC) if c.is_ascii()=>self.calc(c as u8),
            Some(NOTES)=>match c {
                '\u{3}'=>self.notice=if crate::appwin::copy(&self.note[..self.len]){b"Copied"}else{b"Login first"},
                '\u{16}'=>{
                    let n=crate::appwin::paste(&mut self.note[self.len..]);
                    if n>0 {self.len+=n;self.dirty=true;self.notice=b"Pasted";}
                    else {self.notice=b"Empty or too long";}
                }
                '\n'=>self.save(),
                '\u{8}' if self.len>0=>{self.len-=1; self.dirty=true; self.notice=b"";}
                c if c.is_ascii() && !c.is_ascii_control() && self.len<63=>{
                    self.note[self.len]=c as u8; self.len+=1;
                    self.dirty=true; self.notice=b"";
                }
                _=>{}
            }
            _=>match c.to_ascii_lowercase() {
                '1'|'h'=>self.launch(HOME), '2'|'s'=>self.launch(SYSTEM),
                '3'|'a'=>self.launch(AUDIT), 'c'=>self.launch(CALC),
                'o'=>self.launch(SOC), 'm'=>self.launch(MEDIA),'d'=>self.launch(STORE),'w'=>self.launch(WEB),'f'=>self.launch(FILES),'p'=>self.launch(SETTINGS),
                't'=>self.launch(TERM), 'n'=>self.launch(NOTES), _=>{}
            }
        }
        true
    }

    fn setting(&mut self,i:usize) {
        match i {
            0=>self.plain=!self.plain,
            1=>self.fast=!self.fast,
            2=>self.bright=!self.bright,
            3=>self.light=!self.light,
            4=>{self.wallpaper=(self.wallpaper+1)%3;self.plain=false;},
            _=>{}
        }
    }

    fn press(&mut self) {
        let (x,y)=(self.x,self.y);
        if self.top_click(x,y){return;}
        if (696..756).contains(&y) && (DOCK-78..DOCK).contains(&x){self.windows.toggle_desktop();return;}
        if (696..756).contains(&y) && ((5..83).contains(&x) || (DOCK..DOCK+78*SOC as i32).contains(&x)) {
            let id=if x<83 {SOC}else{((x-DOCK)/78) as usize};
            if self.windows.focus()==Some(id) {self.windows.items[id].hidden=true;}
            else {self.launch(id);}
            return;
        }
        let Some(id)=self.windows.hit(x,y) else {return;};
        self.windows.raise(id);
        let r=self.windows.items[id].bounds();
        let (u,v)=(x-r.x,y-r.y);
        if v<40 {
            let win=&mut self.windows.items[id];
            if u>=r.w-37 {
                if id>=APP {crate::appwin::send(id,5);return;}
                if id==FILES && !BROWSER.lock().close() {return;}
                if id==NOTES && self.dirty { self.notice=b"Save or revert first"; return; }
                if id==MEDIA {crate::media::close();}
                win.open=false;
            } else if u>=r.w-70 {win.max=!win.max;}
            else if u>=r.w-103 {win.hidden=true;}
            else {self.windows.begin(id,x,y,false);}
            return;
        }
        if u>=r.w-21 && v>=r.h-21 { self.windows.begin(id,x,y,true); return; }
        let (u,v)=(u-(r.w-DEFAULT[id].w)/2,v-(r.h-DEFAULT[id].h)/2);
        match id {
            i if i>=APP=>{
                self.capture=Some(i);
                self.pointer(i,2);
            }
            AUDIT=>{
                if Rect::new(308,46,146,30).has(u,v) {self.shield=!self.shield;}
                else if self.shield {crate::shield::press(u,v);}
            }
            SOC=>crate::soc::press(u,v),
            MEDIA=>if crate::media::press(u,v){self.launch(FILES);},
            STORE=>if self.store.press(u,v) {self.launch(TERM);},
            WEB=>crate::web::press(u,v),
            FILES=>BROWSER.lock().press(u,v),
            SETTINGS=>{
                for i in 0..5 {
                    if Rect::new(22,84+i*54,480,48).has(u,v) {self.setting(i as usize);}
                }
            }
            SYSTEM=>{
                if Rect::new(255,306,155,37).has(u,v) {self.tasks=!self.tasks; self.first=0;}
                if self.tasks && Rect::new(24,306,115,37).has(u,v) {
                    self.first=crate::scheduler::process_page(self.first)[3].map_or(0,|v|v.0);
                }
            }
            HOME=>{
                for i in 0..6 {
                    if tile(i).has(u,v) {
                        self.launch(i+1);
                        break;
                    }
                }
            }
            CALC=>{
                for i in 0..KEYS.len() {
                    if button(i).has(u,v) {self.calc(KEYS[i]);break;}
                }
            }
            NOTES=>{
                for i in 0..6 {
                    if Rect::new(18,56+i*42,107,36).has(u,v) {
                        if self.dirty {self.notice=b"Save or revert first";}
                        else {self.load_note(i as u8);}
                        return;
                    }
                }
                if Rect::new(468,255,116,40).has(u,v) {self.save();}
                if Rect::new(339,255,116,40).has(u,v) {self.load_note(self.slot);}
            }
            _=>{}
        }
    }

    fn pointer(&self,id:usize,kind:u64){
        let r=self.windows.items[id].bounds();
        let x=self.x-r.x-(r.w-DEFAULT[id].w)/2-12;
        let y=self.y-r.y-(r.h-DEFAULT[id].h)/2-44;
        if (0..720).contains(&x) && (0..468).contains(&y){
            crate::appwin::send(id,kind|((x as u64)<<8)|((y as u64)<<24));
        }
    }
    fn event(&mut self,e:Motion)->bool {
        let speed=if self.fast {2} else {1};
        self.x=(self.x+e.dx*speed).clamp(0,W as i32-1);
        self.y=(self.y+e.dy*speed).clamp(0,H as i32-1);
        let changed=e.buttons^self.buttons;
        self.buttons=e.buttons;
        if crate::shell::auth_prompt() {
            self.windows.end();
            self.windows.raise(TERM);
            return changed!=0;
        }
        if changed&2!=0 && e.buttons&2!=0 {
            self.windows.end();
            self.launch(HOME);
            return true;
        }
        if changed&1!=0 && e.buttons&1==0 && self.windows.focus()==Some(FILES){
            let r=self.windows.items[FILES].bounds();
            BROWSER.lock().release(self.x-r.x-(r.w-DEFAULT[FILES].w)/2,self.y-r.y-(r.h-DEFAULT[FILES].h)/2);
        }
        if let Some(id)=self.capture {
            if e.buttons&1==0 || self.windows.focus()!=Some(id) {
                self.capture=None;
                crate::appwin::send(id,4);
            } else {self.pointer(id,3);}
        }
        if changed&1!=0 {
            if e.buttons&1!=0 {self.press();} else {self.windows.end();}
            return true;
        }
        e.buttons&1!=0 && self.windows.held(self.x,self.y)
    }
}

fn tile(i:usize)->Rect {
    Rect::new(22+174*(i%3) as i32,75+133*(i/3) as i32,164,119)
}
fn button(i:usize)->Rect {
    Rect::new(19+73*(i%4) as i32,115+59*(i/4) as i32,if i==17 {214} else {68},53)
}

fn terminal(c:&mut Canvas,x:i32,y:i32) {
    c.fill(x+12,y+46,808,458,0x080f1c);
    for row in 0..25 { terminal_row(c,x,y,row); }
}

fn terminal_row(c:&mut Canvas,x:i32,y:i32,row:usize) {
    for column in 0..80 {
        let [mut ch,fg]=video::cell(row*80+column);
        if ch==b' ' || ch==0 {continue;}
        ch=match ch { 0xcd=>b'-',0xba=>b'|',128..=255=>b'+', _=>ch };
        let col=match fg&15 {12=>0xff837e,11=>MINT,10=>0x90e59c,15=>INK,_=>MUTED};
        c.text(x+16+column as i32*10,y+50+row as i32*18,&[ch],col);
    }
}

impl Ui {
    fn window(&self,c:&mut Canvas,id:usize) {
        let win=self.windows.items[id];
        let r=win.bounds();
        let (x,y,w,h)=(r.x,r.y,r.w,r.h);
        let active=self.windows.focus()==Some(id);
        let col=if active {ACCENT[id]} else {MUTED};
        c.round(x+3,y+7,w,h,16,0x09121f);
        c.round(x,y,w,h,15,if active {0x47617a} else {0x2b3d58});
        c.round(x+1,y+1,w-2,h-2,14,SURFACE);
        c.round(x+2,y+2,w-4,38,13,if active {PANEL} else {0x18253a});
        c.round(x+17,y+15,10,10,5,col);
        title(c,x+39,y+11,id,INK);
        c.fill(x+w-93,y+24,12,2,MUTED);
        c.fill(x+w-60,y+15,12,12,MUTED);
        c.fill(x+w-58,y+17,8,8,PANEL);
        c.line(x+w-27,y+15,x+w-17,y+25,0xff998c);
        c.line(x+w-17,y+15,x+w-27,y+25,0xff998c);
        if !win.max {
            c.line(x+w-17,y+h-8,x+w-8,y+h-17,MUTED);
            c.line(x+w-12,y+h-7,x+w-7,y+h-12,MUTED);
        }
        let x=x+(w-DEFAULT[id].w)/2;
        let y=y+(h-DEFAULT[id].h)/2;
        match id {
            HOME=>{
                for i in 0..6 {
                    let t=tile(i);
                    let (u,v)=(x+t.x,y+t.y);
                    c.round(u,v,t.w,t.h,12,PANEL);
                    icon(c,i+1,u+61,v+21);
                    let label=NAME[i+1];
                    c.text(u+82-label.len() as i32*5,v+77,label,INK);
                }
                c.text(x+23,y+349,b"D Store  F Files  P Settings  W Web  M Media  O SOC",MUTED);
            }
            i if i>=APP=>crate::appwin::draw(c,i,x+12,y+44),
            SOC=>crate::soc::draw(c,x,y),
            MEDIA=>crate::media::draw(c,x,y),
            STORE=>self.store.draw(c,x,y),
            WEB=>crate::web::draw(c,x,y),
            FILES=>BROWSER.lock().draw(c,x,y),
            SETTINGS=>{
                c.text(x+24,y+53,b"DESKTOP    /    CURRENT BOOT",MUTED);
                for (i,(label,enabled)) in [
                    (&b"Low-detail background"[..],self.plain),
                    (b"Double pointer speed",self.fast),
                    (b"Bright yellow pointer",self.bright),
                    (b"Light desktop",self.light),
                    (match self.wallpaper {1=>&b"Wallpaper / Lagoon"[..],2=>b"Wallpaper / Violet",3=>b"Wallpaper / Custom",_=>b"Wallpaper / Dusk"}, self.wallpaper!=0)
                ].iter().enumerate() {
                    let v=y+84+i as i32*54;
                    c.round(x+22,v,480,48,11,PANEL);
                    c.number(x+38,v+15,i as u64+1,MUTED);
                    c.text(x+71,v+15,label,INK);
                    c.round(x+418,v+9,64,30,14,if *enabled {MINT} else {0x44516a});
                    c.round(x+if *enabled {454} else {422},v+13,22,22,10,SURFACE);
                }
                if let Some(n)=self.digits {
                    c.text(x+25,y+354,b"RGB #",MUTED);
                    c.text(x+75,y+354,&self.hex[..n],INK);
                    c.text(x+165,y+354,b"Enter applies / Space cancels",MUTED);
                } else {c.text(x+25,y+354,b"1-4 toggle   5 cycle   G custom RGB",MUTED);}
            }
            TERM=>terminal(c,x,y),
            CALC=>{
                c.round(x+19,y+51,287,53,10,0x080f1c);
                let label: &[u8] = if self.error { &b"Invalid or overflow"[..] }
                    else if self.count==0 { &b"0"[..] } else { &self.expression[..self.count] };
                c.text(x+302-label.len() as i32*10,y+68,label,if self.error {ACCENT[CALC]} else {INK});
                for i in 0..KEYS.len() {
                    let b=button(i);
                    let bw=b.w;
                    c.round(x+b.x,y+b.y,bw,b.h,9,if i==17 {MINT} else {PANEL});
                    let fg=if i==17 {SURFACE} else if i<4 || i%4==3 {ACCENT[CALC]} else {INK};
                    c.text(x+b.x+bw/2-5,y+b.y+17,&KEYS[i..i+1],fg);
                }
            }
            NOTES=>{
                for i in 0..6 {
                    let v=y+56+i*42;
                    let chosen=i as u8==self.slot;
                    c.round(x+18,v,107,36,7,if chosen {0x423b32} else {PANEL});
                    c.text(x+33,v+9,b"Note",INK);
                    c.number(x+87,v+9,i as u64+1,if chosen {ACCENT[NOTES]} else {MUTED});
                }
                c.text(x+151,y+63,crate::services::status(),MUTED);
                c.round(x+147,y+97,437,104,9,0x080f1c);
                for (j,row) in self.note[..self.len].chunks(40).enumerate() {
                    c.text(x+162,y+113+j as i32*24,row,INK);
                }
                c.fill(x+162+(self.len%40) as i32*10,y+113+(self.len/40) as i32*24,2,18,ACCENT[NOTES]);
                let label: &[u8] = if !self.notice.is_empty() {self.notice}
                    else if self.dirty {b"Unsaved changes"} else {b"Shared notes  /  Enter to save"};
                c.text(x+151,y+215,label,ACCENT[NOTES]);
                c.number(x+152,y+265,self.len as u64,INK);
                c.text(x+175,y+265,b"/ 63",MUTED);
                c.round(x+339,y+255,116,40,8,PANEL);
                c.text(x+367,y+266,b"Revert",INK);
                c.round(x+468,y+255,116,40,8,ACCENT[NOTES]);
                c.text(x+506,y+266,b"Save",SURFACE);
            }
            SYSTEM if self.tasks=>{
                c.text(x+25,y+60,b"TID      PROGRAM        CAP MASK",MUTED);
                let page=crate::scheduler::process_page(self.first);
                for (i,&(id,p,mask)) in page[..3].iter().flatten().enumerate() {
                    let v=y+99+i as i32*52;
                    let name=crate::programs::PROGRAMS.get(p as usize).map_or(if p==crate::dpm::PROCESS {&b"disk app"[..]}else{&b"boot"[..]},|p|p.name);
                    c.round(x+22,v,388,42,8,PANEL);
                    c.number(x+30,v+12,id as u64,MINT);
                    c.text(x+114,v+12,name,INK);
                    c.number(x+266,v+12,mask as u64,INK);
                }
                c.round(x+24,y+306,115,37,7,PANEL);
                c.text(x+46,y+315,if page[3].is_some() {b"Next"} else {b"First"},INK);
                c.round(x+255,y+306,155,37,7,PANEL);
                c.text(x+281,y+315,b"Overview",MINT);
            }
            SYSTEM=>{
                let (_,live)=crate::scheduler::thread_stats();
                let total=RAM.load(Ordering::Relaxed)/1024;
                let used=total.saturating_sub(crate::memory::frames_free() as u64*4);
                for (k,(label,value)) in [
                    (&b"CPU busy % (sampled)"[..],crate::interrupts::cpu_percent()),
                    (b"RAM used KiB",used), (b"RAM usable KiB",total),
                    (b"Heap free KiB",crate::allocator::heap_free() as u64/1024),
                    (b"Live threads",live as u64),
                ].iter().enumerate(){
                    let v=y+62+k as i32*43;
                    c.text(x+26,v,label,MUTED); c.number(x+267,v,*value,INK);
                    c.fill(x+25,v+30,385,1,PANEL);
                }
                c.text(x+26,y+291,crate::services::status(),MINT);
                c.text(x+26,y+319,b"1024 x 768    XRGB",MUTED);
                c.round(x+255,y+306,155,37,7,PANEL);
                c.text(x+278,y+315,b"Processes",MINT);
            }
            _=>{
                c.text(x+24,y+53,if self.shield {b"SHIELD  /  SECURITY"} else {b"RECENT EVENTS"},MUTED);
                c.round(x+308,y+46,146,30,8,PANEL);
                c.text(x+349,y+52,if self.shield {b"Events"} else {b"Shield"},MINT);
                if self.shield {crate::shield::draw(c,x,y);return;}
                for j in 0..11 {
                    if let Some((line,warning))=crate::audit::newest_line(j) {
                        let v=y+80+j as i32*26;
                        if j%2==0 {c.round(x+17,v,440,25,4,PANEL);}
                        c.text(x+27,v+3,&line,if warning {ACCENT[CALC]} else {INK});
                        if warning {c.text(x+362,v+3,b"REVIEW",ACCENT[CALC]);}
                    }
                }
            }
        }
    }

    fn bar(&self,c:&mut Canvas) {
        c.fill(0,0,1024,36,0x09121f);
        c.line(18,10,26,24,MINT); c.line(26,24,34,10,MINT);
        c.line(23,10,29,19,INK);
        c.text(49,9,b"Start",INK);
        if let Some(id)=self.windows.focus() {
            c.fill(160,9,1,18,0x465974);
            title(c,180,9,id,ACCENT[id]);
        }
        if crate::shell::signed_in() && crate::audit::pending_review() {
            c.round(310,6,52,24,7,0xff907d);
            c.text(321,9,b"SOC",0x080f1c);
        }
        crate::media::indicator(c);
        c.text(494,9,b"Alerts",MUTED);
        if self.panel!=2 && crate::notices::unread(){c.round(562,12,9,9,4,0xffcd75);}
        c.text(631,9,b"Running",MUTED);
        c.text(773,9,b"Power",MUTED);
        if let Some(date)=self.date {c.text(911,9,&date.clock(),INK);}
        else {c.text(911,9,b"--:--",MUTED);}
    }

    fn draw(&self,c:&mut Canvas) {
        if self.plain { c.fill(0,0,1024,768,0x132338); }
        else if self.wallpaper==0 {wallpaper(c);}
        else {
            let (a,b)=if self.wallpaper==3 {(blend(self.custom,0x000000,175),self.custom)}else if self.wallpaper==1 {(0x073347,0x219785)}else{(0x181839,0x875493)};
            for y in 0..768 {c.fill(0,y,1024,1,blend(a,b,(y/3) as u32));}
            for i in 0..7 {
                let d=480-i*58;
                c.round(540+i*29,130+i*29,d,d,d/2,blend(a,b,((i*89+110)%256) as u32));
            }
        }
        self.bar(c);
        for &id in &self.windows.order {
            if self.windows.items[id].visible() {self.window(c,id);}
        }
        c.round(0,691,1024,71,20,0x32435a);
        c.round(1,692,1022,69,19,0x111c2d);
        c.round(101,702,42,42,11,0x849ab8);
        c.round(108,711,28,19,3,0x112139);
        c.fill(114,733,16,2,0x112139);
        for id in 0..APP {
            let x=if id==SOC {5} else {DOCK+id as i32*78};
            if self.windows.focus()==Some(id) { c.round(x+7,697,64,56,13,0x31435d); }
            icon(c,id,x+18,702);
            if self.windows.items[id].open {
                c.round(x+32,749,14,3,1,if self.windows.items[id].hidden {MUTED} else {ACCENT[id]});
            }
        }
        if let Some(i)=dock_hover(self.x,self.y){
            let label:&[u8]=if i==0{b"Show / restore"}else{NAME[i-1]};
            let w=label.len() as i32*10+24;
            let x=if i==SOC+1 {16} else {(122+i as i32*78-w/2).min(1016-w)};
            c.round(x,650,w,34,8,PANEL);
            c.text(x+12,658,label,INK);
        }
        self.top_panel(c);
    }

    fn present(&self,mut full:bool,refresh:u8,old:(i32,i32)) {
        crate::canvas::LIGHT.store(self.light,Ordering::Relaxed);
        use crate::mouse::{CLOCK,PLAYBACK,CLIENT,INPUT};
        let mut c=FRAME.lock();
        let tick=refresh&CLOCK!=0;
        let play=refresh&PLAYBACK!=0;
        let focus=self.windows.focus();
        let mut client=refresh&CLIENT!=0;
        // Timed changes in a background window require normal z-order
        // composition. Frontmost clients may redraw in place.
        if tick || play {
            for id in [SYSTEM,AUDIT,WEB,FILES,STORE,MEDIA,SOC] {
                let due=if id==MEDIA {play} else {tick};
                if due && self.windows.items[id].visible() {
                    if focus==Some(id) {client=true;} else {full=true;}
                }
            }
        }
        let mut rows=if full || tick || refresh&INPUT!=0 {video::take_rows()} else {0};
        if !self.windows.items[TERM].visible() {rows=0;}
        if rows!=0 && focus!=Some(TERM) {full=true;}
        if refresh!=0 && (self.panel!=0 || dock_hover(self.x,self.y).is_some()) {full=true;}
        if client {
            // A snapped window can extend its shadow under the dock.
            if let Some(id)=focus {
                let r=self.windows.items[id].bounds();
                if r.y+r.h+7>691 {full=true;}
            }
        }
        if full {
            self.draw(&mut c);
            video::present(&c.0,0,0,W,H);
        } else {
            video::present(&c.0,old.0 as usize,old.1 as usize,18,24);
            if tick || play {
                self.bar(&mut c);
                video::present(&c.0,0,0,W,36);
            }
            if let Some(id)=focus.filter(|_|client) {
                let r=self.windows.items[id].bounds();
                self.window(&mut c,id);
                video::present(&c.0,r.x as usize,r.y as usize,(r.w+3) as usize,(r.h+7) as usize);
            } else if rows!=0 {
                // Only patch the frontmost window. Match the centering used by window().
                let r=self.windows.items[TERM].bounds();
                let x=r.x+(r.w-DEFAULT[TERM].w)/2;
                let y=r.y+(r.h-DEFAULT[TERM].h)/2;
                while rows!=0 {
                    let row=rows.trailing_zeros() as usize;
                    rows &= rows-1;
                    let top=y+50+row as i32*18;
                    c.fill(x+16,top,800,18,0x080f1c);
                    terminal_row(&mut c,x,y,row);
                    video::present(&c.0,(x+16) as usize,top as usize,800,18);
                }
            }
        }
        // Restore backing pixels after presenting the pointer so no trail remains.
        let (x,y)=(self.x as usize,self.y as usize);
        let mut saved=[0u32;18*24];
        let width=18.min(W-x);
        let height=24.min(H-y);
        for j in 0..height {
            let o=(y+j)*W+x;
            saved[j*18..j*18+width].copy_from_slice(&c.0[o..o+width]);
            for i in 0..width {
                let edge=j*3/4;
                let body=j<20 && i<=edge && (j<14 || i<20-j);
                let tail=j>=13 && j<23 && i>=(j-13)/2+5 && i<=(j-13)/2+9;
                if body || tail {
                    c.0[o+i]=if i==0 || i==edge || j==0 || j==22 {0x06101b} else if self.bright {0xffec55} else {0xffffff};
                }
            }
        }
        video::present(&c.0,x,y,width,height);
        for j in 0..height {
            let o=(y+j)*W+x;
            c.0[o..o+width].copy_from_slice(&saved[j*18..j*18+width]);
        }
    }
}

pub fn open_soc() {
    if !video::start(){crate::shell::out(b"graphics unavailable",crate::RED);return;}
    let mut ui=UI.lock();
    ui.launch(SOC);
    ui.present(true,0,(0,0));
}

pub fn open_store() {
    if !video::start(){crate::shell::out(b"graphics unavailable",crate::RED);return;}
    let mut ui=UI.lock();
    ui.launch(STORE);
    ui.present(true,0,(0,0));
}

pub fn open() {
    if !video::start() {crate::desktop::open(); return;}
    let mut ui=UI.lock();
    ui.launch(HOME);
    ui.present(true,0,(0,0));
}

pub fn shortcut(code:u8){
    if !video::active() || crate::shell::auth_prompt(){return;}
    let mut ui=UI.lock();
    ui.panel=0;
    ui.windows.end();
    match code {
        15=>ui.windows.cycle(),
        75|77=>ui.windows.snap(code==77),
        46|47 if matches!(ui.windows.focus(),Some(NOTES|FILES)|Some(APP..))=>{
            ui.key(if code==46 {'\u{3}'}else{'\u{16}'});
        }
        _=>{}
    }
    crate::mouse::redraw();
}

pub fn handle(c:char)->bool {
    if !video::active() {return false;}
    let mut ui=UI.lock();
    if crate::shell::auth_prompt() {
        ui.launch(TERM);
        crate::mouse::redraw();
        return false;
    }
    if ui.panel!=0 {ui.panel=0; ui.confirm=0; crate::mouse::redraw();}
    if ui.windows.focus()==Some(TERM) && (c.is_ascii_graphic() || c==' ' || c=='\u{8}') {
        crate::mouse::redraw_input();
        return false;
    }
    let before=ui.windows.focus();
    let consumed=ui.key(c);
    if before==ui.windows.focus() && matches!(before,Some(NOTES|CALC|FILES|WEB|MEDIA|SOC)) {
        crate::mouse::request(crate::mouse::CLIENT);
    } else {crate::mouse::redraw();}
    consumed
}

fn dock_hover(x:i32,y:i32)->Option<usize>{
    if (696..756).contains(&y) && (5..83).contains(&x){return Some(SOC+1);}
    if (696..756).contains(&y) && (DOCK-78..DOCK+78*SOC as i32).contains(&x){
        Some(((x-DOCK+78)/78) as usize)
    }else{None}
}

pub fn poll(queue:&ArrayQueue<Motion>,refresh:u8) {
    if !video::active() {return;}
    let mut ui=UI.lock();
    if refresh&crate::mouse::CLOCK!=0 || ui.date.is_none() {
        if let Some(date)=crate::calendar::rtc(){ui.date=Some(date);}
    }
    let old=(ui.x,ui.y);
    let mut full=crate::appwin::service(&mut ui.windows) || refresh&crate::mouse::FULL!=0;
    for _ in 0..128 {
        let Some(e)=queue.pop() else {break;};
        full|=ui.event(e);
    }
    full|=crate::dfir::poll();
    if crate::media::poll(){ui.launch(MEDIA);full=true;}
    full|=dock_hover(old.0,old.1)!=dock_hover(ui.x,ui.y);
    if full || refresh!=0 || old!=(ui.x,ui.y) {
        ui.present(full,refresh,old);
    }
}

use core::sync::atomic::{AtomicU64,Ordering};
static RAM:AtomicU64=AtomicU64::new(0);
pub fn set_ram(bytes:u64){RAM.store(bytes,Ordering::Relaxed);}

impl Ui {
    fn top_click(&mut self,x:i32,y:i32)->bool {
        if y<36 && (310..362).contains(&x) && crate::shell::signed_in() && crate::audit::pending_review(){
            crate::soc::notifications();self.launch(SOC);return true;
        }
        if y<36 && (370..470).contains(&x){crate::media::mute();self.panel=0;return true;}
        if y<36 {
            let id=match x {0..=158=>1,480..=612=>2,613..=748=>3,749..=878=>4,_=>5};
            self.panel=if id==self.panel {0}else{id};
            self.confirm=0;
            return true;
        }
        if self.panel==0 {return false;}
        match self.panel {
            1 if (14..292).contains(&x) && (52..52+APP as i32*49).contains(&y)=>{
                self.launch(((y-52)/49) as usize);
            }
            1 if (308..572).contains(&x) && (99..451).contains(&y)=>{
                let name=crate::dpm::shortcuts()[((y-99)/44) as usize];
                if name!=crate::dpm::Name::EMPTY {
                    let result=crate::dpm::act(b"run",name);
                    if result==Ok(&b"window opened"[..]) {self.panel=0;return true;}
                    if let Err(msg)=result {
                        crate::shell::clear_output();
                        crate::shell::out(msg,crate::RED);
                    }
                    self.launch(TERM);
                }
            }
            2 if (900..990).contains(&x) && (48..90).contains(&y)=>crate::notices::clear(),
            2 if (440..1000).contains(&x) && (55..410).contains(&y)=>self.launch(AUDIT),
            3 if (610..1000).contains(&x) && (55..550).contains(&y)=>{
                let i=((y-55)/33) as usize;
                if let Some(id)=(0..COUNT).filter(|&j| self.windows.items[j].open).nth(i) {
                    self.launch(id);
                }
            }
            4 if (600..1004).contains(&x) && (122..165).contains(&y)=>{
                let action=if x<802 {1} else {2};
                if !crate::shell::operator_active() {self.confirm=3;return true;}
                if self.windows.items[APP..].iter().any(|w|w.open) || self.dirty || BROWSER.lock().dirty() {self.confirm=4;return true;}
                if action!=self.confirm || crate::interrupts::ticks()>self.deadline {
                    self.confirm=action;
                    self.deadline=crate::interrupts::ticks()+90;
                    return true;
                }
                let _=crate::ops::sync();
                // Only the emulated QEMU PC. Never send host shutdown commands.
                use x86_64::instructions::port::Port;
                crate::wan::disable();
                // SAFETY: QEMU ACPI S5 or i8042 reset. Keep IRQs off during the write.
                x86_64::instructions::interrupts::without_interrupts(||unsafe{
                    if action==1 {Port::<u16>::new(0x604).write(0x2000);}
                    else {Port::<u8>::new(0x64).write(0xfe);}
                });
            }
            _=>{}
        }
        self.panel=0; self.confirm=0;
        true
    }

    fn top_panel(&self,c:&mut Canvas) {
        match self.panel {
            1=>{
                c.round(12,41,282,612,12,SURFACE);
                let apps=crate::dpm::shortcuts();
                if apps[0]!=crate::dpm::Name::EMPTY {
                    let count=apps.iter().take_while(|n|**n!=crate::dpm::Name::EMPTY).count();
                    c.round(303,41,274,68+44*count as i32,12,SURFACE);
                    c.text(323,63,b"Installed apps",MUTED);
                    for (i,name) in apps[..count].iter().enumerate() {
                        let v=99+i as i32*44;
                        c.round(310,v,260,40,7,PANEL);
                        c.round(325,v+13,14,14,7,MINT);
                        c.text(357,v+11,name.bytes(),INK);
                        c.text(540,v+11,b">",MINT);
                    }
                }
                for i in 0..APP {
                    let y=52+i as i32*49;
                    icon(c,i,24,y+3);
                    c.text(84,y+15,NAME[i],INK);
                    if self.windows.items[i].open {c.round(263,y+20,8,8,4,MINT);}
                }
            }
            2=>{
                c.round(435,42,570,374,12,SURFACE);
                c.text(459,60,b"Notifications   /   click for Audit",MINT);
                c.text(908,60,b"Clear",MUTED);
                let mut count=0;
                for item in crate::notices::read() {
                    if item.text.is_empty(){break;}
                    let v=97+count*30;
                    c.text(459,v,item.app.title(),MINT);
                    c.text(630,v,&item.text[..item.text.len().min(35)],if item.error{ACCENT[CALC]}else{INK});
                    count+=1;
                }
                for i in 0..(10-count) as usize {
                    if let Some((line,warn))=crate::audit::newest_line(i) {
                        let v=97+(count+i as i32)*30;
                        c.text(459,v,&line,INK);
                        c.text(840,v,if warn {b"Review"}else{b"Event"},if warn{ACCENT[CALC]}else{MUTED});
                    }
                }
            }
            3=>{
                c.round(605,43,400,516,12,SURFACE);
                for (i,id) in (0..COUNT).filter(|&j|self.windows.items[j].open).enumerate(){
                    let y=62+i as i32*33;
                    title(c,630,y,id,INK);
                    c.text(866,y,if self.windows.items[id].hidden {b"Minimized"}else{b"Open"},ACCENT[id]);
                }
            }
            4=>{
                c.round(588,42,424,148,12,SURFACE);
                let msg:&[u8]=match self.confirm {
                    3=>b"Sign in as operator first",
                    4=>b"Save edits and close Store apps",
                    1|2 if crate::interrupts::ticks()<=self.deadline=>b"Click same button again to confirm",
                    _=>b"Virtual machine power",
                };
                c.text(603,60,msg,INK);
                c.text(603,89,b"Restart needs -AllowRestart at boot",MUTED);
                for (x,label) in [(602,&b"Shut down"[..]),(804,b"Restart")] {
                    c.round(x,122,194,43,8,PANEL); c.text(x+46,135,label,ACCENT[CALC]);
                }
            }
            5=>{
                c.round(626,42,382,321,12,SURFACE);
                if let Some(d)=self.date {
                    c.text(649,61,b"QEMU RTC",MUTED);
                    c.number(846,61,d.month as u64,INK);
                    c.text(878,61,b"/",MUTED);
                    c.number(903,61,d.year as u64,INK);
                    c.text(649,101,b"Mo   Tu   We   Th   Fr   Sa   Su",MUTED);
                    let first=d.first_monday_index();
                    for day in 1..=crate::calendar::days(d.year,d.month) {
                        let idx=(day-1+first) as i32;
                        let (x,y)=(649+(idx%7)*50,137+(idx/7)*35);
                        if day==d.day {c.round(x-8,y-6,37,29,8,PANEL);}
                        c.number(x,y,day as u64,if day==d.day {MINT}else{INK});
                    }
                } else {c.text(649,61,b"Clock unavailable",MUTED);}
            }
            _=>{}
        }
    }
}
