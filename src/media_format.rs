//! Checked byte ranges for the built-in reader. No allocation or recursion.
//! All offsets refer to the immutable snapshot passed to inspect().
type Result<T>=core::result::Result<T,&'static [u8]>;
const BAD:&[u8]=b"Invalid or incomplete media";
const PCM:&[u8]=b"Use PCM mono/stereo, 8 or 16 bit";
const DIB:&[u8]=b"Use uncompressed BMP or BGR24 AVI";
fn u16le(b:&[u8],p:usize)->Result<usize>{
    Ok(u16::from_le_bytes(b.get(p..p+2).ok_or(BAD)?.try_into().unwrap()) as usize)
}
fn u32le(b:&[u8],p:usize)->Result<usize>{
    Ok(u32::from_le_bytes(b.get(p..p+4).ok_or(BAD)?.try_into().unwrap()) as usize)
}

#[derive(Clone,Copy,Default)]
pub struct Bitmap{
    pub w:usize,pub h:usize,bpp:usize,stride:usize,top:bool,palette:usize,colors:usize,
}
impl Bitmap{
    fn parse(b:&[u8],base:usize)->Result<Self>{
        let header=u32le(b,0)?;
        let w=u32le(b,4)?;
        let signed=u32le(b,8)? as i32;
        let h=signed.unsigned_abs() as usize;
        let bpp=u16le(b,14)?;
        if !(40..=b.len()).contains(&header) || !(1..=4096).contains(&w) ||
            !(1..=4096).contains(&h) || u16le(b,12)?!=1 || u32le(b,16)?!=0 ||
            !matches!(bpp,1|4|8|24|32){return Err(DIB);}
        let colors=if bpp<=8 {
            let n=u32le(b,32)?;
            if n>1<<bpp{return Err(BAD);}
            if n==0 {1<<bpp}else{n}
        }else{0};
        if header+4*colors>b.len(){return Err(BAD);}
        Ok(Self{w,h,bpp,stride:(w*bpp).div_ceil(32)*4,top:signed<0,palette:base+header,colors})
    }
    pub fn pixel(self,b:&[u8],base:usize,x:usize,y:usize)->u32{
        let row=base+(if self.top{y}else{self.h-1-y})*self.stride;
        let at=row+x*self.bpp/8;
        let p=if self.bpp<=8{
            let shift=8-self.bpp-(x*self.bpp%8);
            let index=(b[at] as usize>>shift)&((1<<self.bpp)-1);
            if index>=self.colors{return 0;}
            self.palette+4*index
        }else{at};
        u32::from_le_bytes([b[p],b[p+1],b[p+2],0])
    }
}

#[derive(Clone,Copy,Default)]
pub struct Sound{pub hz:usize,channels:usize,bytes:usize}
impl Sound{
    fn parse(b:&[u8])->Result<Self>{
        let hz=u32le(b,4)?;
        let channels=u16le(b,2)?;
        let bits=u16le(b,14)?;
        if u16le(b,0)?!=1 || !(8000..=48000).contains(&hz) || !matches!(channels,1|2) ||
            !matches!(bits,8|16) || u16le(b,12)?!=channels*bits/8{return Err(PCM);}
        Ok(Self{hz,channels,bytes:bits/8})
    }
    fn stride(self)->usize{self.bytes*self.channels}
}

#[derive(Clone,Copy)]
struct Span{offset:usize,first:usize}
pub struct Clip{
    pub image:Bitmap, pub sound:Sound, pub frames:usize, pub samples:usize,
    pub micros:usize, pictures:[usize;600], audio:[Span;1024], segments:usize,
}
impl Clip{
    pub const EMPTY:Self=Self{
        image:Bitmap{w:0,h:0,bpp:0,stride:0,top:false,palette:0,colors:0},
        sound:Sound{hz:0,channels:0,bytes:0},frames:0,samples:0,micros:0,
        pictures:[0;600],audio:[Span{offset:0,first:0};1024],segments:0,
    };
    pub fn inspect(&mut self,b:&[u8])->Result<()>{
        self.frames=0;self.segments=0;self.samples=0;self.micros=0;
        self.image=Bitmap::default();self.sound=Sound::default();
        if b.starts_with(b"BM"){
            let image=Bitmap::parse(b.get(14..).ok_or(BAD)?,14)?;
            let p=u32le(b,10)?;
            if p<image.palette+image.colors*4 || p+image.h*image.stride>b.len(){return Err(BAD);}
            self.image=image;self.frames=1;self.pictures[0]=p;
            return Ok(());
        }
        if !b.starts_with(b"RIFF"){return Err(b"Choose a BMP, PCM WAV or raw AVI");}
        let end=u32le(b,4)?+8;
        let file=b.get(..end).filter(|s|s.len()>=12).ok_or(BAD)?;
        let wave=match &file[8..12]{b"WAVE"=>true,b"AVI "=>false,_=>return Err(BAD)};
        let mut p=12;
        let mut movie=None;
        while let Some((id,start,d))=chunk(file,&mut p)? {
            match id{
                b"fmt " if wave && self.sound.hz==0=>self.sound=Sound::parse(d)?,
                b"data" if wave=>self.audio_chunk(start,d.len())?,
                b"LIST" if !wave && d.starts_with(b"hdrl")=>self.headers(d)?,
                b"LIST" if !wave && d.starts_with(b"movi")=>movie=Some((start,d)),
                _=>{}
            }
        }
        if wave {return if self.samples==0 {Err(BAD)}else{Ok(())};}
        let (base,data)=movie.ok_or(BAD)?;
        if self.image.w==0 || self.micros==0{return Err(BAD);}
        let mut cursor=4;
        while let Some((id,start,d))=chunk(data,&mut cursor)?{
            match id{
                b"00db"|b"00dc" if !d.is_empty()=>{
                    if self.frames>=self.pictures.len(){return Err(b"AVI limit: 600 frames");}
                    if d.len()!=self.image.stride*self.image.h{return Err(DIB);}
                    self.pictures[self.frames]=base+start;
                    self.frames+=1;
                }
                b"01wb"=>self.audio_chunk(base+start,d.len())?,
                b"JUNK"|b"00db"|b"00dc"=>{}
                _=>return Err(b"Unsupported AVI stream"),
            }
        }
        if self.frames==0{return Err(BAD);}
        Ok(())
    }
    fn headers(&mut self,b:&[u8])->Result<()>{
        let mut p=4;
        let mut index=0;
        while let Some((id,_,d))=chunk(b,&mut p)?{
            if id!=b"LIST" || !d.starts_with(b"strl"){continue;}
            let mut at=4;
            let (mut header,mut format)=(&b""[..],&b""[..]);
            while let Some((tag,_,part))=chunk(d,&mut at)?{
                match tag {b"strh"=>header=part,b"strf"=>format=part,_=>{}}
            }
            match (index,header.get(..4).ok_or(BAD)?){
                (0,b"vids")=>{
                    let (scale,rate)=(u32le(header,20)?,u32le(header,24)?);
                    if rate==0{return Err(BAD);}
                    self.micros=1_000_000*scale/rate;
                    if !(16_000..=2_000_000).contains(&self.micros){return Err(BAD);}
                    self.image=Bitmap::parse(format,0)?;
                    if self.image.bpp!=24{return Err(DIB);}
                }
                (1,b"auds")=>self.sound=Sound::parse(format)?,
                _=>return Err(b"Use video first, optional PCM second"),
            }
            index+=1;
        }
        Ok(())
    }
    fn audio_chunk(&mut self,start:usize,len:usize)->Result<()>{
        if len==0{return Ok(());}
        let stride=self.sound.stride();
        if stride==0 || len%stride!=0 || self.segments==self.audio.len(){return Err(PCM);}
        self.audio[self.segments]=Span{offset:start,first:self.samples};
        self.segments+=1;
        self.samples+=len/stride;
        Ok(())
    }
    pub fn duration(&self)->usize{
        let audio=self.samples*48000/self.sound.hz.max(1);
        audio.max(self.frames*self.micros*48/1000)
    }
    pub fn picture(&self,position:usize)->usize{
        let index=(position*1000/(self.micros.max(1)*48)).min(self.frames.saturating_sub(1));
        self.pictures[index]
    }
    pub fn stereo(&self,b:&[u8],position:usize)->[i16;2]{
        let s=self.sound;
        let i=position*s.hz/48000;
        if i>=self.samples{return [0;2];}
        let part=self.audio[self.audio[..self.segments].partition_point(|a|a.first<=i)-1];
        let at=part.offset+(i-part.first)*s.stride();
        let read=|j:usize|if s.bytes==1{(b[j] as i16-128)*256}else{i16::from_le_bytes([b[j],b[j+1]])};
        [read(at),read(at+(s.channels-1)*s.bytes)]
    }
}

type Chunk<'a>=(&'a [u8],usize,&'a [u8]);
fn chunk<'a>(b:&'a [u8],p:&mut usize)->Result<Option<Chunk<'a>>>{
    if *p>=b.len(){return Ok(None);}
    let start=*p+8;
    let len=u32le(b,*p+4)?;
    let bytes=b.get(start..start+len).ok_or(BAD)?;
    let id=&b[*p..*p+4];
    *p=start+len+(len&1);
    Ok(Some((id,start,bytes)))
}

#[test]
fn indexed_bitmap_bounds_and_orientation(){
    let mut b=[0u8;70];
    b[..2].copy_from_slice(b"BM");
    b[10]=62;b[14]=40;b[18]=2;b[22]=2;b[26]=1;b[28]=4;b[46]=2;
    b[58..61].copy_from_slice(&[1,2,3]);
    b[62]=0x10;b[66]=0x01;
    let mut c=Clip::EMPTY;
    for n in 0..b.len(){assert!(c.inspect(&b[..n]).is_err());}
    c.inspect(&b).unwrap();
    assert_eq!(c.image.pixel(&b,c.picture(0),1,0),0x030201);
    b[22..26].copy_from_slice(&(-2i32).to_le_bytes());
    c.inspect(&b).unwrap();
    assert_eq!(c.image.pixel(&b,c.picture(0),0,0),0x030201);
    b[10]=54;assert!(c.inspect(&b).is_err());
    b[10]=62;b[21]=255;assert!(c.inspect(&b).is_err());
}

#[test]
fn pcm_mono_conversion_and_rejection(){
    let mut b=*b"RIFF&\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0\x40\x1f\0\0\x40\x1f\0\0\x01\0\x08\0data\x02\0\0\0\0\xff";
    let mut c=Clip::EMPTY;
    for n in 0..b.len(){assert!(c.inspect(&b[..n]).is_err());}
    c.inspect(&b).unwrap();
    assert_eq!(c.duration(),12);
    assert_eq!(c.stereo(&b,5),[-32768;2]);
    assert_eq!(c.stereo(&b,6),[32512;2]);
    assert_eq!(c.stereo(&b,12),[0;2]);
    b[20]=3;assert!(c.inspect(&b).is_err());
    b[20]=1;b[43]=255;assert!(c.inspect(&b).is_err());
}
