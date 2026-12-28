//! Clipped, allocation-free XRGB drawing primitives.
use crate::video::{W,H};
pub type Color = u32;
pub struct Canvas(pub [u32; W*H]);

pub fn blend(a: Color, b: Color, t: u32) -> Color {
    let pair = |m| (((a & m)*(256-t) + (b & m)*t) >> 8) & m;
    pair(0xff00ff) | pair(0x00ff00)
}

impl Canvas {
    pub fn fill(&mut self,x:i32,y:i32,w:i32,h:i32,c:Color) {
        let a = x.max(0);
        let b = (x+w).min(W as i32);
        if b <= a { return; }
        for j in y.max(0)..(y+h).min(H as i32) {
            let i = j as usize*W + a as usize;
            // SAFETY: the row is clipped to the array, x86_64 has no SIMD in the kernel.
            unsafe {
                core::arch::asm!("cld","rep stosd", inout("rdi") self.0.as_mut_ptr().add(i) => _,
                    inout("rcx") (b-a) as usize => _, in("eax") c, options(nostack));
            }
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
