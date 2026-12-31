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
mod wan {pub fn submit(_:&[u8],_:&[u8],_:bool)->Result<(),&'static [u8]>{Ok(())}}
#[path="src/reader.rs"] mod reader;
#[path="src/page.rs"] mod page;
#[path="src/windows.rs"] mod windows;
#[path="src/web.rs"] mod web;
#[path="src/calendar.rs"] mod calendar;
#[path="src/http.rs"] mod http;
