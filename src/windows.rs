//! Window geometry and z-order. Kept independent of VGA for host tests.
pub const HOME:usize=0;
pub const TERM:usize=1;
pub const NOTES:usize=2;
pub const CALC:usize=3;
pub const SYSTEM:usize=4;
pub const AUDIT:usize=5;
pub const FILES:usize=6;
pub const SETTINGS:usize=7;
pub const WEB:usize=8;
pub const STORE:usize=9;
pub const MEDIA:usize=10;
pub const SOC:usize=11;
pub const APP:usize=12;
pub const COUNT:usize=APP+4;
pub const DOCK:i32=161;
#[derive(Clone,Copy,Debug,PartialEq)]
pub struct Rect {pub x:i32,pub y:i32,pub w:i32,pub h:i32}
impl Rect {
    pub const fn new(x:i32,y:i32,w:i32,h:i32)->Self { Self{x,y,w,h} }
    pub fn has(self,x:i32,y:i32)->bool {
        x>=self.x && x<self.x+self.w && y>=self.y && y<self.y+self.h
    }
}

pub const DEFAULT:[Rect;COUNT]=[
    Rect::new(232,166,560,384), Rect::new(96,87,832,526),
    Rect::new(130,147,610,328), Rect::new(566,116,326,424),
    Rect::new(100,98,436,356), Rect::new(425,184,474,390),
    Rect::new(192,112,640,480), Rect::new(250,140,524,382),
    Rect::new(166,95,692,520), Rect::new(155,85,714,486),
    Rect::new(132,70,760,552), Rect::new(42,62,940,596),
    Rect::new(140,78,744,524), Rect::new(165,104,744,524),
    Rect::new(190,126,744,524), Rect::new(215,150,744,524),
];

#[derive(Clone,Copy)]
pub struct Window {pub size:Rect,pub max:bool,pub open:bool,pub hidden:bool}
impl Window {
    pub fn bounds(self)->Rect {
        if self.max {Rect::new(12,48,1000,630)} else {self.size}
    }
    pub fn visible(self)->bool { self.open && !self.hidden }
}
pub struct Windows {
    pub items:[Window;COUNT],pub order:[usize;COUNT],
    desktop:u16,
    drag:Option<(usize,i32,i32,bool)>,
}

impl Windows {
    pub const fn new()->Self {
        let mut items=[Window{size:DEFAULT[0],max:false,open:false,hidden:false};COUNT];
        let mut i=0;
        while i<COUNT { items[i].size=DEFAULT[i]; i+=1; }
        Self{items,desktop:0,order:[15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0],drag:None}
    }
    pub fn toggle_desktop(&mut self) {
        if self.desktop==0 {
            for (i,w) in self.items.iter_mut().enumerate() {
                if w.visible(){self.desktop|=1<<i;w.hidden=true;}
            }
        }else{
            for (i,w) in self.items.iter_mut().enumerate() {
                if self.desktop&(1<<i)!=0 && w.open {w.hidden=false;}
            }
            self.desktop=0;
        }
    }
    pub fn focus(&self)->Option<usize> {
        self.order.iter().rev().copied().find(|&i| self.items[i].visible())
    }
    pub fn raise(&mut self,id:usize) {
        let i=self.order.iter().position(|&v| v==id).unwrap();
        self.order[i..].rotate_left(1);
        self.items[id].open=true;
        self.items[id].hidden=false;
    }
    pub fn hit(&self,x:i32,y:i32)->Option<usize> {
        self.order.iter().rev().copied().find(|&i| {
            let w=self.items[i]; w.visible() && w.bounds().has(x,y)
        })
    }
    pub fn begin(&mut self,id:usize,x:i32,y:i32,resize:bool) {
        let r=self.items[id].size;
        if !self.items[id].max {
            self.drag=Some(if resize {(id,x-r.w,y-r.h,true)} else {(id,x-r.x,y-r.y,false)});
        }
    }
    pub fn cycle(&mut self) {
        if let Some(id)=self.order.iter().copied().find(|&i|self.items[i].visible()){self.raise(id);}
    }
    pub fn snap(&mut self,right:bool){
        if let Some(i)=self.focus(){
            let win=&mut self.items[i];
            win.max=false;
            win.size=Rect::new(0,40,DEFAULT[i].w.max(512),650);
            if right {win.size.x=1024-win.size.w;}
        }
    }
    pub fn end(&mut self) { self.drag=None; }
    pub fn held(&mut self,x:i32,y:i32)->bool {
        let Some((id,dx,dy,resize))=self.drag else {return false;};
        let r=&mut self.items[id].size;
        if resize {
            r.w=(x-dx).clamp(DEFAULT[id].w,1024-r.x);
            r.h=(y-dy).clamp(DEFAULT[id].h,690-r.y);
        } else {
            r.x=(x-dx).clamp(0,1024-r.w);
            r.y=(y-dy).clamp(40,690-r.h);
        }
        true
    }
}

#[test]
fn stacking_and_drag_limits() {
    let mut w=Windows::new();
    w.raise(HOME); w.raise(CALC);
    assert_eq!(w.hit(600,210),Some(CALC));
    w.items[CALC].hidden=true;
    assert_eq!(w.hit(600,210),Some(HOME));
    w.begin(HOME,240,174,false);
    w.held(0,0); w.end();
    assert_eq!(w.items[HOME].size,Rect::new(0,40,560,384));
    w.begin(HOME,560,424,true);
    w.held(1100,900); w.end();
    assert_eq!(w.items[HOME].size,Rect::new(0,40,1024,650));
    w.items[HOME].max=true;
    assert_eq!(w.items[HOME].bounds().w,1000);
    w.items[HOME].max=false;
    assert_eq!(w.items[HOME].bounds().w,1024);
    assert!(!w.held(1,1));
}

#[test]
fn dynamic_apps_cycle_and_snap(){
    let mut w=Windows::new();
    w.raise(NOTES);w.raise(APP);w.raise(APP+3);
    w.items[APP].hidden=true;
    w.cycle();assert_eq!(w.focus(),Some(NOTES));
    w.snap(false);assert_eq!(w.items[NOTES].size.x,0);
    w.cycle();assert_eq!(w.focus(),Some(APP+3));
    w.snap(true);assert_eq!(w.items[APP+3].size.x,280);
    w.items[APP+3].open=false;assert_eq!(w.focus(),Some(NOTES));
}
