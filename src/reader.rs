//! Translate a Web address to one bounded WAN command. No network I/O here.
extern crate alloc;
use self::alloc::vec::Vec;

pub const LIMIT: usize = 160;
pub const BRIDGE: &[u8] = b"10.0.2.2 8765 /read/";

pub fn route(input: &[u8], search: bool) -> Result<(Vec<u8>, bool), &'static [u8]> {
    let arg = input.trim_ascii();
    if arg.is_empty() || arg.len() > 64 {
        return Err(b"Enter a host or search term");
    }
    let prefix = search && !arg.starts_with(b"?");
    if search || arg.starts_with(b"!") || arg.starts_with(b"link ") || arg.starts_with(b"?") || arg.starts_with(b"wiki ") || arg.starts_with(b"https://") {
        if prefix && arg.len() == 64 { return Err(b"Search limit: 63 characters"); }
        if arg == b"?" { return Err(b"Enter a search term"); }
        let mut out = BRIDGE.to_vec();
        if prefix { out.extend_from_slice(b"3f"); }
        let digits = b"0123456789abcdef";
        for &b in arg {
            out.push(digits[(b >> 4) as usize]);
            out.push(digits[(b & 15) as usize]);
        }
        return Ok((out, true));
    }
    let arg = arg.strip_prefix(b"http://").unwrap_or(arg);
    if arg.is_empty() || arg.starts_with(b"/") || arg.contains(&b':') {
        return Err(b"Use HOST [PORT] [/path] or HTTPS");
    }
    let mut out = Vec::new();
    for part in arg.split(|&b| b == b' ').filter(|p| !p.is_empty()) {
        if out.is_empty() {
            if let Some(i) = part.iter().position(|&b| b == b'/') {
                out.extend_from_slice(&part[..i]);
                out.push(b' ');
                out.extend_from_slice(&part[i..]);
                continue;
            }
        } else {
            out.push(b' ');
        }
        out.extend_from_slice(part);
    }
    Ok((out, false))
}

#[test]
fn address_formats() {
    assert_eq!(route(b"example.com  80 /", false).unwrap().0, b"example.com 80 /");
    assert_eq!(route(b"http://example.com/a", false).unwrap().0, b"example.com /a");
    assert_eq!(route(b"rust", true).unwrap().0, b"10.0.2.2 8765 /read/3f72757374");
    assert_eq!(route(b"?rust", false), route(b"rust", true));
    assert!(route(b"https://example.com", false).unwrap().1);
    assert!(route(&[b'a';64], true).is_err());
    assert!(route(&[b'a';63], true).unwrap().0.len() <= LIMIT);
}
