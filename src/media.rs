//! Desktop-owned media player. The IRQ path only requests another UI poll.
//! File snapshots are detached from live filesystem nodes before playback.
use crate::{audio::Output,canvas::Canvas,media_format::Clip,interrupts::ticks};
use core::sync::atomic::{AtomicBool,Ordering::Relaxed};
use spin::Mutex;

const MAX:usize=4*1024*1024;
const DARK:u32=0x081322;
const BG:u32=0x203047;
const MINT:u32=0x62eed3;
const WHITE:u32=0xf1f5fd;
const DIM:u32=0xa4b6cc;
const PINK:u32=0xff99bd;
static ACTIVE:AtomicBool=AtomicBool::new(false);
static RAISE:AtomicBool=AtomicBool::new(false);
static HOST:Mutex<[u8;MAX]>=Mutex::new([0;MAX]);
static PLAYER:Mutex<Player>=Mutex::new(Player{
    card:Output::EMPTY,clip:Clip::EMPTY,file:[0;crate::tree::MAX],host_len:0,
    attached:false,ready:false,playing:false,repeat:false,muted:false,volume:70,
    position:0,origin:0,since:0,zoom:0,pan:(0,0),title:[32;24],status:b"Open a media file",
});
struct Player{
    card:Output,clip:Clip,file:[u8;crate::tree::MAX],host_len:usize,
    attached:bool,ready:bool,playing:bool,repeat:bool,muted:bool,volume:u8,
    position:usize,origin:usize,since:u64,zoom:usize,pan:(i32,i32),title:[u8;24],status:&'static [u8],
}
pub fn prepare(offset:x86_64::VirtAddr,frames:&mut crate::memory::BootInfoFrameAllocator){
    let mut p=PLAYER.lock();
    let _=p.card.prepare(offset,frames);
    p.host_len=crate::dpm::firmware(b"opt/deviltalk/media\0",&mut HOST.lock()[..]).unwrap_or(0);
    if p.host_len!=0{p.load_host();}
}
pub fn open(bytes:&[u8],name:&[u8])->bool{
    if !(bytes.starts_with(b"BM") || bytes.starts_with(b"RIFF")) || bytes.len()>crate::tree::MAX{return false;}
    let mut p=PLAYER.lock();
    p.stop();
    p.file[..bytes.len()].copy_from_slice(bytes);
    p.attached=false;
    let result=p.clip.inspect(bytes);
    p.loaded(name,result);
    RAISE.store(true,Relaxed);
    crate::mouse::redraw();
    true
}
pub fn tick(){if ACTIVE.load(Relaxed){crate::mouse::request(crate::mouse::PLAYBACK);}}
pub fn poll()->bool{
    if ACTIVE.load(Relaxed){PLAYER.lock().advance();}
    RAISE.swap(false,Relaxed)
}
pub fn close(){PLAYER.lock().stop();}
pub fn mute(){PLAYER.lock().volume(0);}
pub fn indicator(c:&mut Canvas){
    let p=PLAYER.lock();
    let color=if p.muted || !p.card.available(){DIM}else if p.playing{MINT}else{WHITE};
    c.round(370,5,100,26,7,BG);
    c.fill(381,15,5,7,color);
    for i in 0..5 {c.fill(386+i,14-i,1,9+2*i,color);}
    if p.muted || !p.card.available(){c.text(405,9,if p.muted{b"Mute"}else{b"Off"},color);}
    else{c.number(403,9,p.volume as u64,color);c.text(434,9,b"%",color);}
}

impl Player{
    fn loaded(&mut self,name:&[u8],result:Result<(),&'static [u8]>){
        self.title.fill(32);
        let n=name.len().min(24);
        self.title[..n].copy_from_slice(&name[..n]);
        self.ready=result.is_ok();
        self.zoom=0;self.pan=(0,0);
        self.status=match result{
            Err(e)=>e,
            Ok(()) if self.clip.duration()==0=>b"Image",
            Ok(())=>b"Ready",
        };
    }
    fn load_host(&mut self){
        if self.host_len==0 {self.status=b"No -Media file attached";return;}
        self.stop();
        self.attached=true;
        let p=&mut *self;
        let result=p.clip.inspect(&HOST.lock()[..p.host_len]);
        p.loaded(b"Attached media",result);
    }
    fn pause(&mut self){
        self.playing=false;
        ACTIVE.store(false,Relaxed);
        self.card.stop();
        if self.ready && self.clip.duration()!=0 {self.status=b"Paused";}
    }
    fn stop(&mut self){
        self.pause();
        self.position=0;
        if self.ready && self.clip.duration()!=0 {self.status=b"Stopped";}
    }
    fn output(&self)->bool{self.clip.samples!=0 && self.card.available()}
    fn gain(&self)->u8{if self.muted{0}else{self.volume}}
    fn play(&mut self){
        if !self.ready || self.clip.duration()==0{return;}
        if self.clip.frames==0 && !self.output(){self.status=b"Enable -Audio in launcher";return;}
        if self.position>=self.clip.duration(){self.position=0;}
        self.origin=self.position;self.since=ticks();
        if self.output(){
            let gain=self.gain();
            let host=HOST.lock();let bytes:&[u8]=if self.attached{&host[..]}else{&self.file};
            self.card.start(self.position,&self.clip,bytes,gain);
        }
        self.status=if self.clip.samples!=0 && !self.output(){b"Playing without audio"}else{b"Playing"};
        self.playing=true;ACTIVE.store(true,Relaxed);
    }
    fn toggle(&mut self){if self.playing{self.pause();}else{self.play();}}
    fn advance(&mut self){
        let end=self.clip.duration();
        self.position=if self.output(){
            let gain=self.gain();
            let host=HOST.lock();let bytes:&[u8]=if self.attached{&host[..]}else{&self.file};
            self.card.position(&self.clip,bytes,gain)
        }else{
            (self.origin+ticks().saturating_sub(self.since) as usize*48*55).min(end)
        };
        if self.position>=end{
            self.pause();self.status=b"Finished";
            if self.repeat{self.play();}
        }
    }
    fn seek(&mut self,pos:usize){
        if !self.ready || self.clip.duration()==0{return;}
        self.position=pos.min(self.clip.duration());
        if self.playing{self.play();}
    }
    fn volume(&mut self,change:i32){
        if change==0{self.muted=!self.muted;}
        else{self.volume=(self.volume as i32+change).clamp(0,100) as u8;self.muted=false;}
        if self.playing && self.output(){self.play();}
    }
    fn scale(&mut self,step:i32){
        self.zoom=(self.zoom as i32+step).clamp(0,5) as usize;
        self.pan=(0,0);
    }
}

pub fn key(k:char){
    let mut p=PLAYER.lock();
    let pos=p.position;
    match k{
        ' '| '\n'=>p.toggle(),
        's'=>p.stop(),'m'=>p.volume(0),'l'=>p.repeat=!p.repeat,
        '+'|'='=>p.scale(1),'-'=>p.scale(-1),'0'=>p.scale(-5),
        '←' if p.zoom!=0=>p.pan.0=(p.pan.0-50).max(-16384),
        '→' if p.zoom!=0=>p.pan.0=(p.pan.0+50).min(16384),
        '↑' if p.zoom!=0=>p.pan.1=(p.pan.1-50).max(-16384),
        '↓' if p.zoom!=0=>p.pan.1=(p.pan.1+50).min(16384),
        '←'=>p.seek(pos.saturating_sub(48000)),'→'=>p.seek(pos+48000),
        '↑'=>p.volume(10),'↓'=>p.volume(-10),_=>{}
    }
}

pub fn press(x:i32,y:i32)->bool{
    let mut p=PLAYER.lock();
    if (50..84).contains(&y){
        match x{
            16..=109=>return true,116..=229=>p.load_host(),
            466..=527=>p.scale(-5),534..=587=>p.scale(-1),594..=647=>p.scale(1),
            654..=743=>crate::audio::beep(),_=>{}
        }
    }else if (438..465).contains(&y) && (24..=736).contains(&x) {
        let end=p.clip.duration();
        p.seek(end*(x-24) as usize/712);
    }else if (470..506).contains(&y){
        match x{
            16..=119=>p.toggle(),126..=211=>p.stop(),218..=307=>p.repeat=!p.repeat,
            462..=551=>p.volume(0),558..=609=>p.volume(-10),692..=743=>p.volume(10),_=>{}
        }
    }
    false
}

pub fn draw(c:&mut Canvas,x:i32,y:i32){
    let p=PLAYER.lock();
    let button=|c:&mut Canvas,u:i32,v:i32,w:i32,label:&[u8],active:bool|{
        c.round(x+u,y+v,w,34,8,if active{MINT}else{BG});
        c.text(x+u+(w-label.len() as i32*10)/2,y+v+8,label,if active{DARK}else{WHITE});
    };
    button(c,16,50,94,b"Files",false);
    button(c,116,50,114,b"Attached",p.attached);
    c.text(x+239,y+58,&p.title[..22],DIM);
    button(c,466,50,62,b"Fit",p.zoom==0);
    button(c,534,50,54,b"-",false);button(c,594,50,54,b"+",false);
    button(c,654,50,90,b"Beep",false);
    c.round(x+16,y+94,728,340,10,DARK);
    let host=HOST.lock();let bytes:&[u8]=if p.attached{&host[..]}else{&p.file};
    if !p.ready{
        c.text(x+86,y+189,b"Media library",PINK);
        c.text(x+86,y+228,b"Open a BMP, PCM WAV or uncompressed AVI in Files.",WHITE);
        c.text(x+86,y+262,b"Or use -Media at startup, then choose Attached.",DIM);
        c.text(x+86,y+315,p.status,MINT);
    }else if p.clip.frames!=0{
        let image=p.clip.image;
        let base=p.clip.picture(p.position);
        let scale=if p.zoom==0 {(704*1024/image.w).min(320*1024/image.h).min(8192)}
            else{1024<<(p.zoom-1)};
        let w=(image.w*scale/1024).max(1);
        let h=(image.h*scale/1024).max(1);
        let dw=w.min(704);let dh=h.min(320);
        let left=((w-dw) as i32/2+p.pan.0).clamp(0,(w-dw) as i32) as usize;
        let top=((h-dh) as i32/2+p.pan.1).clamp(0,(h-dh) as i32) as usize;
        for j in 0..dh{
            let row=(y as usize+264-dh/2+j)*crate::video::W+x as usize+380-dw/2;
            let sy=(top+j)*image.h/h;
            for i in 0..dw{c.0[row+i]=image.pixel(bytes,base,(left+i)*image.w/w,sy);}
        }
    }else{
        c.text(x+55,y+134,b"PCM   /   waveform",PINK);
        c.number(x+530,y+134,p.clip.sound.hz as u64,WHITE);
        c.text(x+594,y+134,b"Hz",DIM);
        for i in 0..166 {
            let at=i*p.clip.duration()/166;
            let mut peak=0;
            for k in 0..24 {
                let sample=p.clip.stereo(bytes,at+k*p.clip.duration()/(166*24))[0];
                peak=peak.max((sample as i32).abs());
            }
            let h=2+peak*80/32768;
            c.fill(x+48+i as i32*4,y+271-h,3,h*2,if at<p.position{MINT}else{0x6686b0});
        }
    }
    let duration=if p.ready{p.clip.duration()}else{0};
    c.round(x+24,y+448,712,7,3,BG);
    let progress=(p.position*712/duration.max(1)) as i32;
    if progress>0{c.fill(x+24,y+448,progress,7,MINT);}
    if duration!=0{c.round(x+18+progress,y+445,13,13,6,WHITE);}
    button(c,16,470,104,if p.playing{b"Pause"}else{b"Play"},p.playing);
    button(c,126,470,86,b"Stop",false);
    button(c,218,470,90,b"Loop",p.repeat);
    c.number(x+328,y+478,(p.position/48000) as u64,WHITE);
    c.text(x+373,y+478,b"/",DIM);c.number(x+392,y+478,(duration/48000) as u64,WHITE);
    c.text(x+437,y+478,b"s",DIM);
    button(c,462,470,90,if p.muted{b"Unmute"}else{b"Mute"},p.muted);
    button(c,558,470,52,b"-",false);
    c.number(x+628,y+478,p.volume as u64,WHITE);c.text(x+660,y+478,b"%",DIM);
    button(c,692,470,52,b"+",false);
    c.text(x+22,y+519,p.status,MINT);
    if p.ready && p.clip.frames!=0{
        c.number(x+341,y+519,p.clip.image.w as u64,WHITE);c.text(x+387,y+519,b"x",DIM);
        c.number(x+405,y+519,p.clip.image.h as u64,WHITE);
    }
    c.text(x+531,y+519,if p.card.available(){b"AC97  /  48 kHz"}else{b"No AC97 output"},DIM);
}
