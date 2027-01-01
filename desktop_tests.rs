#![allow(dead_code)]
extern crate self as spin;
pub struct Mutex<T>(std::sync::Mutex<T>);
impl<T> Mutex<T> {
    const fn new(t:T)->Self { Self(std::sync::Mutex::new(t)) }
    fn lock(&self)->std::sync::MutexGuard<'_,T> {self.0.lock().unwrap()}
}
mod video {pub const W:usize=1024;pub const H:usize=768;}
mod canvas {
    pub struct Canvas;
    impl Canvas {
        pub fn text(&mut self,_:i32,_:i32,_:&[u8],_:u32){}
        pub fn number(&mut self,_:i32,_:i32,_:u64,_:u32){}
        pub fn fill(&mut self,_:i32,_:i32,_:i32,_:i32,_:u32){}
        pub fn round(&mut self,_:i32,_:i32,_:i32,_:i32,_:i32,_:u32){}
    }
}
mod shell {pub fn operator_active()->bool{true}}
mod mouse {pub fn redraw(){}}
#[path="src/downloads.rs"] mod downloads;
mod dpm {
    #[derive(Clone,Copy)]
    pub struct Name;
    impl Name {pub const EMPTY:Self=Self; pub fn parse(_:&[u8])->Option<Self>{Some(Self)}}
}
mod notices {pub fn post(_:crate::dpm::Name,_:&[u8],_:bool){}}
mod files {
    pub fn download(_:&[u8])->Result<[u8;12],&'static [u8]>{Ok(*b"web-0001.bin")}
}
mod wan {
    pub fn cancel(){}
    pub fn busy()->bool{false}
    pub fn download(_:&[u8],_:bool)->Result<(),&'static [u8]>{Ok(())}
    pub fn submit(_:&[u8],_:&[u8],_:bool)->Result<(),&'static [u8]>{Ok(())}
}
#[path="src/reader.rs"] mod reader;
#[path="src/page.rs"] mod page;
#[path="src/windows.rs"] mod windows;
#[path="src/rotation.rs"] mod rotation;
#[path="src/tree.rs"] mod tree;
#[path="src/changes.rs"] mod changes;
#[path="src/evidence.rs"] mod evidence;
#[path="src/detection.rs"] mod detection;
#[path="src/filters.rs"] mod filters;
#[path="src/font.rs"] mod font;
#[path="user/hello/src/math.rs"] mod math;
#[path="src/canvas.rs"] mod pixels;

#[test]
fn fast_fill_respects_odd_edges_and_clipping() {
    std::thread::Builder::new().stack_size(16<<20).spawn(|| {
        use video::{W,H};
        let mut c = pixels::Canvas([0;W*H]);
        let mut expected = vec![0u32;W*H];
        for (x,y,w,h) in [(-3,0,22,3),(1,4,16,1),(3,8,63,2),
                           (1005,13,100,2),(0,767,1024,8),(1023,6,1,1)] {
            let color = 0xabcdef + y as u32;
            c.fill(x,y,w,h,color);
            for j in y..(y+h).min(H as i32) {
                for i in x.max(0)..(x+w).min(W as i32) {
                    expected[j as usize*W+i as usize] = color;
                }
            }
        }
        assert!(c.0[..] == expected[..]);
    }).unwrap().join().unwrap();
}
#[path="src/web.rs"] mod web;
#[path="src/calendar.rs"] mod calendar;
#[path="src/http.rs"] mod http;

#[path="src/media_format.rs"]
mod media_format;
#[test]
fn restore_only_previously_visible_windows(){
    use windows::*;
    let mut w=Windows::new();
    w.raise(FILES);w.items[FILES].hidden=true;
    w.raise(MEDIA);w.raise(APP+3);w.toggle_desktop();
    assert_eq!(w.focus(),None);
    w.items[APP+3].open=false;
    w.toggle_desktop();
    assert_eq!(w.focus(),Some(MEDIA));
    assert!(w.items[FILES].hidden);
    assert!(!w.items[APP+3].open);
}
