//! Pure byte decoders. No device access, packet transmission or execution.
const HEX: &[u8;16] = b"0123456789abcdef";

pub fn hex(data: &[u8], dst: &mut [u8]) {
    for (&b, pair) in data.iter().zip(dst.chunks_exact_mut(2)) {
        pair[0] = HEX[(b >> 4) as usize];
        pair[1] = HEX[(b & 15) as usize];
    }
}

pub fn row(offset: u16, bytes: &[u8]) -> [u8;27] {
    let mut line = [b' ';27];
    hex(&offset.to_be_bytes(), &mut line[..4]);
    for (i,&b) in bytes.iter().take(7).enumerate() {
        hex(&[b], &mut line[5+2*i..7+2*i]);
        line[20+i] = if (32..=126).contains(&b) {b} else {b'.'};
    }
    line
}

fn magic(data: &[u8]) -> Option<(bool,bool)> {
    match data.get(..4)? {
        b"\xd4\xc3\xb2\xa1" => Some((true,false)),
        b"\xa1\xb2\xc3\xd4" => Some((false,false)),
        b"\x4d\x3c\xb2\xa1" => Some((true,true)),
        b"\xa1\xb2\x3c\x4d" => Some((false,true)),
        _ => None,
    }
}

pub fn identify(data: &[u8]) -> &'static [u8] {
    if data.is_empty() { return b"Empty"; }
    if magic(data).is_some() { return b"Classic PCAP"; }
    for (prefix, label) in [
        (&b"\x7fELF"[..], &b"ELF"[..]), (b"MZ",b"DOS MZ"),
        (b"%PDF-",b"PDF"), (b"PK\x03\x04",b"ZIP"),
        (b"\x89PNG\r\n\x1a\n",b"PNG"), (b"\xff\xd8\xff",b"JPEG"),
        (b"GIF87a",b"GIF"), (b"GIF89a",b"GIF"), (b"BM",b"BMP"),
        (b"\x1f\x8b",b"gzip"), (b"\x0a\x0d\x0d\x0a",b"PCAPNG"),
        (b"SQLite format 3\0",b"SQLite"),
    ] {
        if data.starts_with(prefix) { return label; }
    }
    if data.starts_with(b"RIFF") {
        return match data.get(8..12) {
            Some(b"WAVE") => b"WAV", Some(b"AVI ") => b"AVI", _ => b"RIFF",
        };
    }
    if data.iter().all(|b|matches!(b,9|10|13|32..=126)) {b"ASCII text"} else {b"Unknown binary"}
}

#[derive(Default,Debug,PartialEq)]
pub struct Traffic {
    pub packets:u64, pub bytes:u64, pub tcp:u64, pub udp:u64, pub other:u64, pub short:u64,
}

// Count Ethernet IPv4 protocol fields only. Snaplen truncation is legal,
// but an incomplete record or impossible header invalidates the capture.
pub fn pcap(data:&[u8]) -> Result<Traffic,&'static [u8]> {
    let Some((le,nano))=magic(data) else {return Err(b"Need classic PCAP");};
    if data.len()<24 {return Err(b"Short PCAP header");}
    let word=|p:&[u8]| {
        let bytes=[p[0],p[1],p[2],p[3]];
        if le {u32::from_le_bytes(bytes)} else {u32::from_be_bytes(bytes)}
    };
    let version=if le {[2,0,4,0]} else {[0,2,0,4]};
    if data[4..8]!=version || word(&data[20..])!=1 {return Err(b"Need Ethernet PCAP 2.4");}
    let snap=word(&data[16..]);
    if snap==0 {return Err(b"Invalid snapshot length");}
    let mut rest=&data[24..];
    let mut result=Traffic::default();
    while !rest.is_empty() {
        if rest.len()<16 {return Err(b"Short record header");}
        let cap=word(&rest[8..]);
        let original=word(&rest[12..]);
        if cap>original || cap>snap || word(&rest[4..]) >= (if nano {1_000_000_000} else {1_000_000}) {
            return Err(b"Invalid PCAP record");
        }
        rest=&rest[16..];
        if cap as usize>rest.len() {return Err(b"Short record data");}
        let (frame,next)=rest.split_at(cap as usize);
        rest=next;
        result.packets+=1;
        result.bytes+=cap as u64;
        if cap<original {result.short+=1;}
        if frame.len()>=34 && frame[12..14]==[8,0] && frame[14]>>4==4 {
            let ihl=(frame[14]&15) as usize*4;
            let total=u16::from_be_bytes([frame[16],frame[17]]) as usize;
            if ihl>=20 && frame.len()>=14+ihl && total>=ihl && total+14<=original as usize {
                match frame[23] {
                    6=>{result.tcp+=1;continue;}
                    17=>{result.udp+=1;continue;}
                    _=>{}
                }
            }
        }
        result.other+=1;
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signatures_and_partial_hex_row() {
        assert_eq!(identify(b"\x89PNG\r\n\x1a\n"),b"PNG");
        assert_eq!(identify(b"RIFF1234WAVE"),b"WAV");
        assert_eq!(identify(b"\x7fELF"),b"ELF");
        assert_eq!(identify(b"\x89PNG"),b"Unknown binary");
        assert_eq!(&row(31,b"a\x00\xff"),b"001f 6100ff         a..    ");
    }
    #[test]
    fn pcap_bounds_and_byte_orders() {
        for le in [true,false] {
            for nano in [true,false] {
                let mut data=[0u8;74];
                let mut put=|pos:usize,n:u32|data[pos..pos+4].copy_from_slice(
                    &(if le {n.to_le_bytes()} else {n.to_be_bytes()}));
                put(0,if nano {0xa1b23c4d} else {0xa1b2c3d4});
                put(4,if le {0x00040002}else{0x00020004});
                put(16,64); put(20,1); put(32,34); put(36,54);
                data[52]=8; data[54]=0x45; data[57]=40; data[63]=6;
                let r=pcap(&data).unwrap();
                assert_eq!((r.tcp,r.bytes,r.short),(1,34,1));
                data[63]=17;
                assert_eq!(pcap(&data).unwrap().udp,1);
                data[54]=0x4f;
                assert_eq!(pcap(&data).unwrap().other,1);
                for n in 0..data.len() {
                    assert_eq!(pcap(&data[..n]).is_ok(),n==24);
                }
                data[32..36].fill(255);
                assert!(pcap(&data).is_err());
            }
        }
    }
}
