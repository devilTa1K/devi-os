//! Only complete, unambiguously framed successful responses can become files.
pub const MAX:usize=32768;
pub const WIRE:usize=MAX+8192;
type Result<T>=core::result::Result<T,&'static [u8]>;
const BAD:&[u8]=b"invalid HTTP response";
const SHORT:&[u8]=b"incomplete HTTP response";
pub struct Response {pub start:usize,pub end:usize,pub complete:bool,pub status:usize,pub ok:bool}

pub fn parse(raw:&mut [u8],closed:bool)->Result<Response>{
    let header=raw.windows(4).position(|s|s==b"\r\n\r\n").filter(|&i|i<=8188).ok_or(BAD)?;
    let start=header+4;
    let mut lines=raw[..header].split(|&b|b==10);
    let first=lines.next().ok_or(BAD)?.trim_ascii_end();
    if !(first.starts_with(b"HTTP/1.0 ") || first.starts_with(b"HTTP/1.1 ")) ||
        first.len()<12 || !first[9..12].iter().all(u8::is_ascii_digit) ||
        first.get(12).is_some_and(|&b|b!=32){return Err(BAD);}
    let status=first.len();
    let ok=&first[9..12]==b"200";
    let (mut length,mut chunked)=(None,false);
    for line in lines{
        let i=line.iter().position(|&b|b==b':').ok_or(BAD)?;
        let key=&line[..i];
        let value=line[i+1..].trim_ascii();
        if key.is_empty() || !key.iter().all(u8::is_ascii_graphic){return Err(BAD);}
        if key.eq_ignore_ascii_case(b"content-length"){
            if length.is_some() || !value.iter().all(u8::is_ascii_digit){return Err(BAD);}
            length=Some(core::str::from_utf8(value).ok().and_then(|v|v.parse::<usize>().ok()).ok_or(BAD)?);
        }else if key.eq_ignore_ascii_case(b"transfer-encoding"){
            if chunked || !value.eq_ignore_ascii_case(b"chunked"){return Err(BAD);}
            chunked=true;
        }else if key.eq_ignore_ascii_case(b"content-encoding") && !value.eq_ignore_ascii_case(b"identity"){
            return Err(b"compressed body unsupported");
        }
    }
    let full=raw.len()==WIRE;
    let mut end=start;
    let complete=if chunked {
        if length.is_some(){return Err(BAD);}
        let mut p=start;
        loop{
            let Some(i)=raw[p..].windows(2).position(|s|s==b"\r\n") else{
                if full{break false;}return Err(SHORT);
            };
            let hex=raw[p..p+i].split(|&c|c==b';').next().ok_or(BAD)?;
            if !hex.iter().all(u8::is_ascii_hexdigit){return Err(BAD);}
            let n=core::str::from_utf8(hex).ok().and_then(|v|usize::from_str_radix(v,16).ok()).ok_or(BAD)?;
            p+=i+2;
            if n==0 {
                if raw[p..]!=*b"\r\n"{return Err(BAD);}
                break true;
            }
            let take=n.min(raw.len()-p).min(MAX-(end-start));
            raw.copy_within(p..p+take,end);
            end+=take;
            if take<n {if full || end-start==MAX{break false;}return Err(SHORT);}
            p+=n;
            if !raw[p..].starts_with(b"\r\n"){return Err(SHORT);}
            p+=2;
        }
    }else{
        let size=raw.len()-start;
        end+=size.min(MAX);
        if let Some(n)=length{
            if size>n{return Err(BAD);}
            if size<n && !full{return Err(SHORT);}
            n==size && size<=MAX
        } else {
            if !closed && !full{return Err(SHORT);}
            !full && size<=MAX
        }
    };
    Ok(Response{start,end,complete,status,ok})
}

#[test]
fn bounded_framing(){
    let mut r=*b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\na\0b\r\n1\r\nx\r\n0\r\n\r\n";
    let a=parse(&mut r,false).unwrap();
    assert!(a.complete && a.ok);
    assert_eq!(&r[a.start..a.end],b"a\0bx");
    for sample in [
        &b"HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\nab"[..],
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n\r\nno close notify",
    ] {assert!(parse(&mut sample.to_vec(),false).is_err());}
}
