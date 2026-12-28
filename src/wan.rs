//! Explicit, synchronous, outbound requests over QEMU user networking.
//! No listening sockets or access from user programs. One request at a time.
use crate::{audit, interrupts::ticks, rtl::{CARD, Card}, shell::{label_num, out}, CYAN, RED, WHITE};
use alloc::{format, vec};
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    socket::{tcp, udp, dns},
    time::Instant,
    wire::{DnsQueryType, EthernetAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address},
};

type Result<T> = core::result::Result<T, &'static [u8]>;
const INVALID: &[u8] = b"invalid address or port";
const FAILED: &[u8] = b"network request failed";
const DNS_FAIL: &[u8] = b"DNS query failed";

fn now() -> Instant { Instant::from_millis((ticks() * 55) as i64) }

struct Link<'a> {
    card: &'a mut Card,
    iface: Interface,
    start: u64,
    port: u16,
}

impl<'a> Link<'a> {
    fn new(card: &'a mut Card) -> Result<Self> {
        let mut config = Config::new(EthernetAddress(card.mac).into());
        // Timer variation for ephemeral ports, not a cryptographic RNG.
        let seed = ticks().wrapping_mul(7919) ^ card.tx.sent;
        config.random_seed = seed;
        let mut iface = Interface::new(config, card, now());
        iface.update_ip_addrs(|ips| {
            ips.push(IpCidr::new(IpAddress::v4(10,0,2,15), 24)).unwrap();
        });
        iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(10,0,2,2)).map_err(|_| FAILED)?;
        Ok(Self { card, iface, start: ticks(), port: 49152 + (seed as u16 & 0x3fff) })
    }

    fn poll(&mut self, sockets: &mut SocketSet<'_>) -> Result<()> {
        if ticks().saturating_sub(self.start) > 18*8 { return Err(b"network timeout"); }
        self.card.budget = 12;
        self.iface.poll(now(), self.card, sockets);
        Ok(())
    }

    fn address(&mut self, name: &str) -> Result<IpAddress> {
        if let Ok(ip) = name.parse::<core::net::Ipv4Addr>() { return Ok(IpAddress::Ipv4(ip)); }
        if name.is_empty() || name.split('.').any(|s| s.is_empty() || s.len()>63 ||
            s.starts_with('-') || s.ends_with('-') ||
            !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'))
            || !name.bytes().any(|c| c.is_ascii_alphabetic()) { return Err(INVALID); }
        let mut set = SocketSet::new(vec![]);
        let h = set.add(dns::Socket::new(&[IpAddress::v4(10,0,2,3)], vec![]));
        let query = set.get_mut::<dns::Socket>(h)
            .start_query(self.iface.context(), name, DnsQueryType::A).map_err(|_| DNS_FAIL)?;
        loop {
            self.poll(&mut set)?;
            match set.get_mut::<dns::Socket>(h).get_query_result(query) {
                Ok(ips) => return ips.first().copied().ok_or(DNS_FAIL),
                Err(dns::GetQueryResultError::Pending) => core::hint::spin_loop(),
                Err(_) => return Err(DNS_FAIL),
            }
        }
    }

    fn udp(&mut self, peer: IpEndpoint, message: &[u8]) -> Result<()> {
        if message.is_empty() { return Err(b"udp HOST PORT TEXT"); }
        let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 1536]);
        let mut socket = udp::Socket::new(buffer(), buffer());
        socket.bind(self.port).map_err(|_| FAILED)?;
        socket.send_slice(message, peer).map_err(|_| FAILED)?;
        let mut set = SocketSet::new(vec![]);
        let h = set.add(socket);
        loop {
            self.poll(&mut set)?;
            if let Ok((data, meta)) = set.get_mut::<udp::Socket>(h).recv() {
                if meta.endpoint == peer {
                    out(&label_num(b"UDP bytes ", data.len() as u64), CYAN);
                    for line in data.chunks(27).take(3) { out(line, WHITE); }
                    return Ok(());
                }
            }
            core::hint::spin_loop();
        }
    }

    fn http(&mut self, peer: IpEndpoint, host: &str, path: &str) -> Result<()> {
        if !path.starts_with('/') || !path.bytes().all(|c| c.is_ascii_graphic()) {
            return Err(b"get HOST [PORT] [/path]");
        }
        let request = format!("GET {path} HTTP/1.0\r\nHost: {host}:{}\r\nConnection: close\r\n\r\n", peer.port);
        let mut socket = tcp::Socket::new(tcp::SocketBuffer::new(vec![0;4096]),
                                          tcp::SocketBuffer::new(vec![0;1024]));
        socket.connect(self.iface.context(), peer, self.port).map_err(|_| INVALID)?;
        let mut set = SocketSet::new(vec![]);
        let h = set.add(socket);
        let mut reply = vec![0;4096];
        let (mut sent, mut used) = (0,0);
        loop {
            self.poll(&mut set)?;
            let sock = set.get_mut::<tcp::Socket>(h);
            if sock.can_send() && sent < request.len() {
                sent += sock.send_slice(&request.as_bytes()[sent..]).map_err(|_| FAILED)?;
            }
            if sock.can_recv() {
                used += sock.recv_slice(&mut reply[used..]).map_err(|_| FAILED)?;
            }
            if used == reply.len() || !sock.is_active() || (sent > 0 && !sock.may_recv()) {
                if used == reply.len() { sock.abort(); } else { sock.close(); }
                self.poll(&mut set)?;
                break;
            }
            core::hint::spin_loop();
        }
        let data = &reply[..used];
        let header = data.windows(4).position(|s| s == b"\r\n\r\n").ok_or(FAILED)?;
        if !data.starts_with(b"HTTP/") { return Err(FAILED); }
        out(data.split(|&b| b == b'\r').next().unwrap_or_default(), CYAN);
        for line in data[header+4..].chunks(27).take(3) { out(line, WHITE); }
        Ok(())
    }

    fn request(&mut self, cmd: &[u8], arg: &[u8]) -> Result<()> {
        let arg = core::str::from_utf8(arg).map_err(|_| INVALID)?;
        let (host, rest) = arg.split_once(' ').unwrap_or((arg, ""));
        if cmd == b"resolve" {
            if !rest.is_empty() { return Err(INVALID); }
            let ip = self.address(host)?;
            out(format!("{ip}").as_bytes(), CYAN);
            return Ok(());
        }
        let (port, body) = if cmd == b"get" && (rest.starts_with('/') || rest.is_empty()) {
            (80, rest)
        } else {
            let (p, body) = rest.split_once(' ').unwrap_or((rest, ""));
            (p.parse::<u16>().ok().filter(|&v| v > 0).ok_or(INVALID)?, body)
        };
        let addr = self.address(host)?;
        let IpAddress::Ipv4(v4) = addr;
        if v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() || v4.is_loopback()
            || matches!(v4.octets(), [10,0,2,0|15|255]) { return Err(INVALID); }
        let peer = IpEndpoint::new(addr, port);
        if cmd == b"udp" { self.udp(peer, body.as_bytes()) }
        else { self.http(peer, host, if body.is_empty() { "/" } else { body }) }
    }
}

pub fn disable() { CARD.lock().enabled = false; }

pub fn command(cmd: &[u8], arg: &[u8], operator: bool) {
    let mut card = CARD.lock();
    if cmd == b"wan" && arg.is_empty() {
        if !card.present() { out(b"RTL8139 absent", RED); return; }
        out(if card.enabled { b"RTL8139 on" } else { b"RTL8139 off" }, CYAN);
        out(b"10.0.2.15/24 gw 10.0.2.2", WHITE);
        out(&label_num(b"sent ", card.tx.sent), WHITE);
        out(&label_num(b"received ", card.received), WHITE);
        return;
    }
    if !operator {
        audit::record(audit::SESSION, 0, 3);
        out(b"operator only: login", RED);
        return;
    }
    if !card.present() { out(b"RTL8139 absent", RED); return; }
    if cmd == b"wan" {
        match arg {
            b"on" => card.enabled = true,
            b"off" => card.enabled = false,
            _ => { out(b"wan on | wan off", RED); return; }
        }
        audit::record(audit::LINK, 0, card.enabled as u64);
        out(if card.enabled { b"RTL8139 on" } else { b"RTL8139 off" }, CYAN);
        return;
    }
    if !card.enabled { out(b"network disabled", RED); return; }
    let result = Link::new(&mut card).and_then(|mut link| link.request(cmd, arg));
    audit::record(audit::LINK, 0, if result.is_err() { 5 } else {
        match cmd { b"udp" => 2, b"get" => 3, _ => 4 }
    });
    if let Err(e) = result { out(e, RED); }
}
