//! IPv4/UDP loopback only. No NIC, external forwarding, or arbitrary endpoints.
//! Single local echo service with an operator-controlled allow rule.
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

static ALLOW: AtomicBool = AtomicBool::new(false);
static ACCEPTED: AtomicU64 = AtomicU64::new(0);
static DROPPED: AtomicU64 = AtomicU64::new(0);
const LOCAL: [u8; 4] = [127, 0, 0, 1];
const ECHO: u16 = 7000;
const CLIENT: u16 = 49152;

pub fn configure(allow: bool) { ALLOW.store(allow, Relaxed); }
pub fn stats() -> (bool, u64, u64) {
    (ALLOW.load(Relaxed), ACCEPTED.load(Relaxed), DROPPED.load(Relaxed))
}

fn checksum(bytes: &[u8], seed: u32) -> u16 {
    let mut sum = seed;
    for pair in bytes.chunks(2) {
        sum += u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]) as u32;
    }
    while sum > 65535 { sum = (sum & 65535) + (sum >> 16); }
    !(sum as u16)
}

fn pseudo(udp_len: usize) -> u32 {
    2 * (0x7f00 + 1) + 17 + udp_len as u32
}

fn encode(data: &[u8], from: u16, to: u16) -> Option<[u8; 92]> {
    if data.is_empty() || data.len() > 64 { return None; }
    let mut packet = [0u8; 92];
    let n = 28 + data.len();
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(n as u16).to_be_bytes());
    packet[8] = 1;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&LOCAL);
    packet[16..20].copy_from_slice(&LOCAL);
    let ip = checksum(&packet[..20], 0);
    packet[10..12].copy_from_slice(&ip.to_be_bytes());
    packet[20..22].copy_from_slice(&from.to_be_bytes());
    packet[22..24].copy_from_slice(&to.to_be_bytes());
    packet[24..26].copy_from_slice(&((n-20) as u16).to_be_bytes());
    packet[28..n].copy_from_slice(data);
    let udp = checksum(&packet[20..n], pseudo(n-20));
    packet[26..28].copy_from_slice(&(if udp == 0 { 65535 } else { udp }).to_be_bytes());
    Some(packet)
}

fn decode(p: &[u8], from: u16, to: u16) -> Option<&[u8]> {
    if !(29..=92).contains(&p.len()) || p[0] != 0x45 || p[8] == 0 || p[9] != 17
        || p[6..8] != [0, 0] || p[12..16] != LOCAL || p[16..20] != LOCAL
        || p[2..4] != (p.len() as u16).to_be_bytes() || checksum(&p[..20], 0) != 0
        || p[20..22] != from.to_be_bytes() || p[22..24] != to.to_be_bytes()
        || p[24..26] != ((p.len()-20) as u16).to_be_bytes() || p[26..28] == [0, 0]
        || checksum(&p[20..], pseudo(p.len()-20)) != 0 {
        return None;
    }
    Some(&p[28..])
}

pub fn echo(data: &[u8], reply: &mut [u8; 64]) -> Option<usize> {
    if !ALLOW.load(Relaxed) {
        DROPPED.fetch_add(1, Relaxed);
        return None;
    }
    let request = encode(data, CLIENT, ECHO)?;
    let n = 28 + data.len();
    let body = decode(&request[..n], CLIENT, ECHO)?;
    let response = encode(body, ECHO, CLIENT)?;
    let received = decode(&response[..n], ECHO, CLIENT)?;
    reply[..received.len()].copy_from_slice(received);
    ACCEPTED.fetch_add(1, Relaxed);
    Some(received.len())
}

#[test]
fn loopback() {
    let mut result = [0; 64];
    assert_eq!(echo(b"abc", &mut result), None);
    configure(true);
    for len in 1..=64 {
        let msg = [42u8; 64];
        assert_eq!(echo(&msg[..len], &mut result), Some(len));
        assert_eq!(result[..len], msg[..len]);
    }
    let mut bad = encode(b"abc", CLIENT, ECHO).unwrap();
    assert!(decode(&bad[..31], ECHO, CLIENT).is_none());
    bad[30] ^= 1;
    assert!(decode(&bad[..31], CLIENT, ECHO).is_none());
    assert!(decode(&bad[..10], CLIENT, ECHO).is_none());
    configure(false);
}
