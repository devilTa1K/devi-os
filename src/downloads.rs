//! Session-scoped download history. Serial transfers share the WAN worker
//! with Web. Only the executor takes these locks or writes to the volume.
use crate::{canvas::Canvas,reader,wan};
use spin::Mutex;
const INK:u32=0xf1f5fd;
const DIM:u32=0xa4b6cc;
const MINT:u32=0x62eed3;
const BG:u32=0x09121f;
const WARN:u32=0xffcd75;
type Result<T>=core::result::Result<T,&'static [u8]>;
#[derive(Clone,Copy,PartialEq)]
enum State {Empty,Queued,Running,Cancelled,Failed,Saved}
#[derive(Clone,Copy)]
struct Item{
    url:[u8;reader::ADDRESS],len:usize,bytes:usize,state:State,
    path:[u8;12],message:&'static [u8],order:u64,
}
impl Item {
    const EMPTY:Self=Self{url:[0;reader::ADDRESS],len:0,bytes:0,state:State::Empty,path:[0;12],message:b"",order:0};
    fn url(&self)->&[u8]{&self.url[..self.len]}
    fn fail(&mut self,msg:&'static [u8]){self.state=State::Failed;self.message=msg;}
}
static LIST:Mutex<[Item;5]>=Mutex::new([Item::EMPTY;5]);
static ORDER:core::sync::atomic::AtomicU64=core::sync::atomic::AtomicU64::new(1);
fn order()->u64{ORDER.fetch_add(1,core::sync::atomic::Ordering::Relaxed)}
pub fn clear(){LIST.lock().fill(Item::EMPTY);}
pub fn add(url:&[u8])->Result<()>{
    if !crate::shell::operator_active(){return Err(b"Login required");}
    if url.len()>reader::ADDRESS{return Err(b"URL too long");}
    if reader::route(url,false)?.1{return Err(b"Use a direct web address");}
    let mut list=LIST.lock();
    let item=list.iter_mut().find(|i|i.state==State::Empty).ok_or(&b"Clear a finished download"[..])?;
    item.url[..url.len()].copy_from_slice(url);
    item.len=url.len();
    item.order=order();
    item.state=State::Queued;
    drop(list);
    pump();
    Ok(())
}
pub fn pump(){
    if !crate::shell::operator_active(){clear();return;}
    if wan::busy(){return;}
    let mut list=LIST.lock();
    if list.iter().any(|i|i.state==State::Running){return;}
    for _ in 0..list.len(){
        let Some(i)=list.iter_mut().filter(|i|i.state==State::Queued).min_by_key(|i|i.order) else{return;};
        let result=reader::route(i.url(),false).and_then(|(arg,_)|wan::download(&arg,reader::secure(i.url())));
        match result {
            Ok(())=>{i.state=State::Running;break;}
            Err(e)=>i.fail(e),
        }
    }
}
pub fn progress(n:usize){
    if let Some(i)=LIST.lock().iter_mut().find(|i|i.state==State::Running){i.bytes=n;}
}
pub fn finish(result:Result<&[u8]>){
    let mut list=LIST.lock();
    let Some(i)=list.iter_mut().find(|i|i.state==State::Running) else{return;};
    match result.and_then(|body|{i.bytes=body.len();crate::files::download(body)}){
        Ok(name)=>{i.path=name;i.state=State::Saved;}
        Err(e)=>i.fail(e),
    }
    let app=crate::dpm::Name::parse(b"downloads").unwrap_or(crate::dpm::Name::EMPTY);
    crate::notices::post(app,if i.state==State::Saved {b"Saved to Files / Downloads"} else {i.message},i.state!=State::Saved);
}
pub fn click(x:i32,y:i32){
    if !(164..444).contains(&y) || !(478..664).contains(&x){return;}
    let mut list=LIST.lock();
    let item=&mut list[((y-164)/56) as usize];
    match item.state {
        State::Running|State::Queued if x<582=>{
            if item.state==State::Running{wan::cancel();}
            item.state=State::Cancelled;
        }
        State::Failed|State::Cancelled if x<582=>{
            item.order=order();item.bytes=0;item.state=State::Queued;
        }
        State::Saved|State::Failed|State::Cancelled if x>=582=>*item=Item::EMPTY,
        _=>{}
    }
    drop(list);
    pump();
}
pub fn draw(c:&mut Canvas,x:i32,y:i32){
    c.round(x+20,y+151,652,299,8,BG);
    let list=LIST.lock();
    if list.iter().all(|i|i.state==State::Empty){
        c.text(x+42,y+220,b"No downloads yet",MINT);
        c.text(x+42,y+255,b"Enter a URL above and click Download.",INK);
        c.text(x+42,y+285,b"Saved files are shared in Files / Downloads.",DIM);
        c.text(x+42,y+315,b"Limit 32 KiB on large disks, 8 KiB on legacy disks.",DIM);
    }
    for (row,i) in list.iter().enumerate(){
        if i.state==State::Empty{continue;}
        let v=y+164+56*row as i32;
        c.round(x+30,v,632,52,7,0x16263b);
        c.text(x+40,v+5,&i.url()[..i.len.min(42)],INK);
        let label:&[u8]=match i.state {
            State::Queued=>b"Queued",State::Running=>b"Receiving",State::Saved=>&i.path,
            State::Failed=>i.message,State::Cancelled=>b"Cancelled",_=>b""
        };
        c.text(x+40,v+28,&label[..label.len().min(29)],if i.state==State::Failed {WARN}else{MINT});
        c.number(x+342,v+28,i.bytes as u64,DIM);c.text(x+402,v+28,b"bytes",DIM);
        if matches!(i.state,State::Running|State::Queued){c.text(x+492,v+17,b"Cancel",WARN);}
        else{
            if i.state!=State::Saved {c.text(x+492,v+17,b"Retry",MINT);}
            c.text(x+598,v+17,b"Clear",DIM);
        }
    }
}

#[test]
fn transfer_order_limits_and_cancel(){
    clear();
    assert!(add(b"?search").is_err());
    for _ in 0..5 {add(b"https://example.com/file").unwrap();}
    assert!(add(b"example.com").is_err());
    progress(501);
    assert_eq!(LIST.lock()[0].bytes,501);
    click(499,180);
    assert!(LIST.lock()[0].state==State::Cancelled);
    assert!(LIST.lock()[1].state==State::Running);
    click(499,180);
    assert!(LIST.lock()[0].state==State::Queued);
    finish(Err(b"TLS certificate rejected"));
    pump();
    assert!(LIST.lock()[1].state==State::Failed);
    assert!(LIST.lock()[2].state==State::Running);
    finish(Ok(b"abc"));
    assert_eq!(LIST.lock()[2].bytes,3);
    assert!(LIST.lock()[2].state==State::Saved);
    click(610,290);
    assert!(LIST.lock()[2].state==State::Empty);
    clear();
}
