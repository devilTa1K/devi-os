//! Convert an address to a WAN command. Only explicit search/helper actions
//! use the preview bridge. An HTTPS failure never changes the route.
extern crate alloc;
use self::alloc::vec::Vec;
pub const ADDRESS:usize=192;
pub const LIMIT:usize=ADDRESS+16;
pub const BRIDGE:&[u8]=b"10.0.2.2 8765 /read/";
const INVALID:&[u8]=b"Invalid host or URL";
pub fn route(input:&[u8],search:bool)->Result<(Vec<u8>,bool),&'static [u8]>{
    let arg=input.trim_ascii();
    if arg.is_empty() || arg.len()>ADDRESS{return Err(INVALID);}
    let prefix=search && !arg.starts_with(b"?");
    if search || matches!(arg[0],b'!'|b'?') || arg.starts_with(b"link ") || arg.starts_with(b"wiki "){
        if arg.len()+prefix as usize>64{return Err(b"Search limit: 63 characters");}
        if matches!(arg,b"?"|b"!"){return Err(b"Enter a search term");}
        let mut out=BRIDGE.to_vec();
        if prefix {out.extend_from_slice(b"3f");}
        let digits=b"0123456789abcdef";
        for &b in arg {
            out.push(digits[(b>>4) as usize]);
            out.push(digits[(b&15) as usize]);
        }
        return Ok((out,true));
    }
    let explicit=arg.starts_with(b"https://") || arg.starts_with(b"http://");
    if !explicit && arg.contains(&32) {
        let mut fields=arg.split(|&b|b==32).filter(|s|!s.is_empty());
        let mut out=fields.next().ok_or(INVALID)?.to_vec();
        for f in fields {out.push(32);out.extend_from_slice(f);}
        return Ok((out,false));
    }
    let value=arg.strip_prefix(b"https://").or_else(||arg.strip_prefix(b"http://")).unwrap_or(arg);
    if !value.iter().all(|b|b.is_ascii_graphic() && *b!=b'\\'){return Err(INVALID);}
    let value=value.split(|&b|b==b'#').next().unwrap_or_default();
    let i=value.iter().position(|b|b"/?".contains(b)).unwrap_or(value.len());
    let mut parts=value[..i].split(|&b|b==b':');
    let host=parts.next().ok_or(INVALID)?;
    if host.is_empty() || host.contains(&b'@') || !host.iter().all(|b|b.is_ascii_alphanumeric() || b".-".contains(b)){return Err(INVALID);}
    let mut out=host.to_vec();
    if let Some(port)=parts.next(){
        if parts.next().is_some() || !port.iter().all(u8::is_ascii_digit) ||
            core::str::from_utf8(port).ok().and_then(|s|s.parse::<u16>().ok()).unwrap_or(0)==0{return Err(INVALID);}
        out.push(32);out.extend_from_slice(port);
    }
    if i<value.len(){
        out.push(32);
        if value[i]==b'?'{out.push(b'/');}
        out.extend_from_slice(&value[i..]);
    }
    Ok((out,false))
}

pub fn secure(input:&[u8])->bool{input.trim_ascii().starts_with(b"https://")}

// Only direct HTTP(S) links. No automatic redirects or embedded requests.
pub fn link(base:&[u8],href:&[u8])->Option<Vec<u8>>{
    let href=href.trim_ascii();
    if href.is_empty() || href[0]==b'#' || href.len()>ADDRESS || href.starts_with(b"//"){return None;}
    let mut url=Vec::new();
    if !href.starts_with(b"https://") && !href.starts_with(b"http://"){
        if href.split(|&b|b==b'/').next()?.contains(&b':'){return None;}
        let base=base.trim_ascii().split(|&b|b==b'?' || b==b'#').next()?;
        let (scheme,host)=if let Some(v)=base.strip_prefix(b"https://"){(&b"https://"[..],v)}
            else {(&b"http://"[..],base.strip_prefix(b"http://").unwrap_or(base))};
        if host.contains(&32){return None;}
        url.extend_from_slice(scheme);
        let end=if href.starts_with(b"/"){host.iter().position(|&b|b==b'/')}
            else {host.iter().rposition(|&b|b==b'/')};
        url.extend_from_slice(&host[..end.unwrap_or(host.len())]);
        if !href.starts_with(b"/"){url.push(b'/');}
    }
    url.extend_from_slice(href);
    if secure(base) && !secure(&url){return None;}
    route(&url,false).ok()?;
    Some(url)
}

#[test]
fn address_formats(){
    assert_eq!(route(b"example.com  80 /",false).unwrap().0,b"example.com 80 /");
    assert_eq!(route(b"http://example.com/a",false).unwrap().0,b"example.com /a");
    assert_eq!(route(b"rust",true).unwrap().0,b"10.0.2.2 8765 /read/3f72757374");
    assert_eq!(route(b"?rust",false),route(b"rust",true));
    let (arg,helper)=route(b"https://host.qemu:9443/a?b#i",false).unwrap();
    assert!(!helper);assert_eq!(arg,b"host.qemu 9443 /a?b");
    assert!(route(&[b'a';64],true).is_err());
    assert!(route(&[b'a';63],true).unwrap().0.len()<=LIMIT);
    for bad in [&b"https://user@host/"[..],b"https://x:0",b"https://x:65536",b"https://x/ a",b"https://x/\nheader"]{
        assert!(route(bad,false).is_err());
    }
    assert_eq!(link(b"https://a/b/index",b"c").unwrap(),b"https://a/b/c");
    assert!(link(b"https://a",b"http://b").is_none());
    assert!(link(b"https://a",b"javascript:void").is_none());
}
