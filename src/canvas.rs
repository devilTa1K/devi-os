//! Clipped, allocation-free XRGB drawing primitives.
use crate::video::{W,H};
pub type Color = u32;
use core::sync::atomic::{AtomicBool,Ordering};
pub static LIGHT:AtomicBool=AtomicBool::new(false);
fn palette(c:Color)->Color {
    if !LIGHT.load(Ordering::Relaxed){return c;}
    match c {
        0x121e30|0x111c2d=>0xf6f9ff,
        0x09121f|0x080f1c|0x132338=>0xe9eff7,
        0x203047|0x18253a|0x31435d|0x423b32=>0xd1dfef,
        0xf1f5fd=>0x112139,0xa4b6cc=>0x425675,
        _=>c,
    }
}
fn ink(c:Color)->Color {
    if !LIGHT.load(Ordering::Relaxed){return c;}
    match c {
        0xff837e|0xff907d=>0x9e2d25,
        0xffcd75|0xf7bb67=>0x804a00,
        0x62eed3|0x90e59c|0x67dfaf|0x9ed49b=>0x006356,
        0x89bbff|0xb4a1ff|0x90dfed=>0x284f9a,
        0x09121f|0x121e30|0x080f1c=>0x112139,
        _=>palette(c),
    }
}
pub struct Canvas(pub [u32; W*H]);

pub fn blend(a: Color, b: Color, t: u32) -> Color {
    let pair = |m| (((a & m)*(256-t) + (b & m)*t) >> 8) & m;
    pair(0xff00ff) | pair(0x00ff00)
}

impl Canvas {
    pub fn fill(&mut self,x:i32,y:i32,w:i32,h:i32,c:Color) {
        let c=palette(c);
        let a = x.max(0);
        let b = (x+w).min(W as i32);
        if b <= a { return; }
        let width=(b-a) as usize;
        let pair=u64::from(c)*0x1_0000_0001;
        for j in y.max(0)..(y+h).min(H as i32) {
            let i=j as usize*W+a as usize;
            let mut span=&mut self.0[i..i+width];
            // In software emulation, repeated string instructions can loop
            // once per pixel. Use plain integer stores for each 64-byte run.
            while span.len()>=16 {
                let (block,tail)=span.split_at_mut(16);
                // SAFETY: eight unaligned x86 stores cover exactly this block.
                unsafe {
                    core::arch::asm!(
                        "mov [{p}], {v}", "mov [{p}+8], {v}",
                        "mov [{p}+16], {v}", "mov [{p}+24], {v}",
                        "mov [{p}+32], {v}", "mov [{p}+40], {v}",
                        "mov [{p}+48], {v}", "mov [{p}+56], {v}",
                        p=in(reg) block.as_mut_ptr(), v=in(reg) pair,
                        options(nostack,preserves_flags));
                }
                span=tail;
            }
            for pixel in span { *pixel=c; }
        }
    }

    pub fn round(&mut self,x:i32,y:i32,w:i32,h:i32,r:i32,c:Color) {
        let r = r.min(w/2).min(h/2);
        self.fill(x,y+r,w,h-2*r,c);
        let mut d=0;
        for row in 0..r {
            while (d+1)*(d+1)+(r-row-1)*(r-row-1) <= r*r { d+=1; }
            self.fill(x+r-d,y+row,w-2*(r-d),1,c);
            self.fill(x+r-d,y+h-row-1,w-2*(r-d),1,c);
        }
    }

    pub fn line(&mut self,x:i32,y:i32,u:i32,v:i32,c:Color) {
        let steps=(u-x).abs().max((v-y).abs()).max(1);
        for k in 0..=steps {
            self.fill(x+(u-x)*k/steps,y+(v-y)*k/steps,2,2,c);
        }
    }

    pub fn text(&mut self,x:i32,y:i32,s:&[u8],color:Color) {
        let color=ink(color);
        for (i,&ch) in s.iter().enumerate() {
            let left=x+i as i32*10;
            if ch==32 || left<0 || left+10>W as i32 || y<0 || y+18>H as i32 { continue; }
            let idx = if (32..127).contains(&ch) { ch-32 } else { b'?'-32 };
            for (j,&row) in crate::font::FONT[idx as usize].iter().enumerate() {
                let off=(y as usize+j)*W+left as usize;
                let mut bits=row;
                let mut k=0;
                while bits!=0 {
                    let a=bits&3;
                    if a!=0 {
                        let p=&mut self.0[off+k];
                        *p=if a==3 { color } else { blend(*p,color,a*85) };
                    }
                    k+=1;
                    bits>>=2;
                }
            }
        }
    }

    pub fn number(&mut self,x:i32,y:i32,n:u64,c:Color) {
        self.text(x,y,crate::math::decimal(n as i64,&mut [0;20]),c);
    }
}
