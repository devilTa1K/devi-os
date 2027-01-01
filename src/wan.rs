//! Explicit, asynchronous, outbound requests over QEMU user networking.
//! No listening sockets or access from user programs. One request at a time.
use crate::{audit, interrupts::ticks, rtl::{CARD, Card}, shell::{label_num, out}, CYAN, RED, WHITE};
use alloc::{format, vec};
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    socket::{tcp, udp, dns, dhcpv4},
    time::Instant,
    wire::{DnsQueryType, EthernetAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address},
};

type Result<T> = core::result::Result<T, &'static [u8]>;
const INVALID: &[u8] = b"invalid address or port";
const FAILED: &[u8] = b"network request failed";
const DNS_FAIL: &[u8] = b"DNS query failed";

fn now() -> Instant { Instant::from_millis((ticks() * 55) as i64) }

struct Link {
    downloading:bool,
    epoch:u64,
    dns:Option<IpAddress>,
    local:Ipv4Address,
    result:Reply,
    iface: Interface,
    start: u64,
    port: u16,
}

impl Link {
    fn new(card: &mut Card, epoch:u64, dynamic:bool) -> Result<Self> {
        let mut config = Config::new(EthernetAddress(card.mac).into());
        // Timer variation for ephemeral ports, not a cryptographic RNG.
        let seed = ticks().wrapping_mul(7919) ^ card.tx.sent;
        config.random_seed = seed;
        let mut iface = Interface::new(config, card, now());
        let local=Ipv4Address::new(10,0,2,15);
        if !dynamic {
            iface.update_ip_addrs(|ips| {ips.push(IpCidr::new(local.into(),24)).unwrap();});
            iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(10,0,2,2)).map_err(|_| FAILED)?;
        }
        Ok(Self { downloading:false, epoch, iface, start: ticks(), port: 49152 + (seed as u16 & 0x3fff),
                  local, dns:Some(IpAddress::v4(10,0,2,3)), result:Reply::new() })
    }

    // Poll at most once per logical tick. Neither the adapter lock nor a
    // borrow of the console is held while the executor runs other tasks.
    async fn poll(&mut self, sockets: &mut SocketSet<'_>) -> Result<()> {
        let before=ticks();
        core::future::poll_fn(|cx| {
            WAKE.register(cx.waker());
            if ticks()!=before || self.epoch!=EPOCH.load(Acquire) {Poll::Ready(())}
            else {Poll::Pending}
        }).await;
        if self.epoch!=EPOCH.load(Acquire) || !crate::shell::operator_active() {
            return Err(b"request cancelled");
        }
        if ticks().saturating_sub(self.start) > 18*20 {return Err(b"network timeout");}
        let mut card=CARD.lock();
        if !card.enabled {return Err(b"network disabled");}
        card.budget=12;
        self.iface.poll(now(), &mut *card, sockets);
        Ok(())
    }

    // Each request uses a fresh interface, so acquire a new lease when in
    // DHCP mode. Never cache an address beyond the lifetime of its socket.
    async fn configure(&mut self) -> Result<()> {
        let mut set=SocketSet::new(vec![]);
        let h=set.add(dhcpv4::Socket::new());
        loop {
            self.poll(&mut set).await?;
            if let Some(dhcpv4::Event::Configured(config))=set.get_mut::<dhcpv4::Socket>(h).poll() {
                self.local=config.address.address();
                self.iface.update_ip_addrs(|ips| {
                    ips.clear();
                    ips.push(IpCidr::Ipv4(config.address)).unwrap();
                });
                if let Some(router)=config.router {
                    self.iface.routes_mut().add_default_ipv4_route(router).map_err(|_|FAILED)?;
                }
                self.dns=config.dns_servers.first().copied().map(IpAddress::Ipv4);
                return Ok(());
            }
        }
    }

    async fn address(&mut self, name: &str) -> Result<IpAddress> {
        // QEMU user-mode networking exposes the host at the gateway.
        if name.eq_ignore_ascii_case("host.qemu") || name.eq_ignore_ascii_case("gateway.qemu"){
            return Ok(IpAddress::v4(10,0,2,2));
        }
        if let Ok(ip) = name.parse::<core::net::Ipv4Addr>() { return Ok(IpAddress::Ipv4(ip)); }
        if name.is_empty() || name.split('.').any(|s| s.is_empty() || s.len()>63 ||
            s.starts_with('-') || s.ends_with('-') ||
            !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'))
            || !name.bytes().any(|c| c.is_ascii_alphabetic()) { return Err(INVALID); }
        let mut set = SocketSet::new(vec![]);
        let h = set.add(dns::Socket::new(&[self.dns.ok_or(DNS_FAIL)?], vec![]));
        let query = set.get_mut::<dns::Socket>(h)
            .start_query(self.iface.context(), name, DnsQueryType::A).map_err(|_| DNS_FAIL)?;
        loop {
            self.poll(&mut set).await?;
            match set.get_mut::<dns::Socket>(h).get_query_result(query) {
                Ok(ips) => return ips.first().copied().ok_or(DNS_FAIL),
                Err(dns::GetQueryResultError::Pending) => core::hint::spin_loop(),
                Err(_) => return Err(DNS_FAIL),
            }
        }
    }

    async fn udp(&mut self, peer: IpEndpoint, message: &[u8]) -> Result<()> {
        if message.is_empty() { return Err(b"udp HOST PORT TEXT"); }
        let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 1536]);
        let mut socket = udp::Socket::new(buffer(), buffer());
        socket.bind(self.port).map_err(|_| FAILED)?;
        socket.send_slice(message, peer).map_err(|_| FAILED)?;
        let mut set = SocketSet::new(vec![]);
        let h = set.add(socket);
        loop {
            self.poll(&mut set).await?;
            if let Ok((data, meta)) = set.get_mut::<udp::Socket>(h).recv() {
                if meta.endpoint == peer {
                    self.result.line(&label_num(b"UDP bytes ", data.len() as u64), CYAN);
                    for line in data.chunks(27).take(3) { self.result.line(line, WHITE); }
                    return Ok(());
                }
            }
            core::hint::spin_loop();
        }
    }

    async fn http(&mut self,peer:IpEndpoint,host:&str,path:&str,secure:bool)->Result<()> {
        if !path.starts_with('/') || !path.bytes().all(|c|c.is_ascii_graphic()){return Err(INVALID);}
        let request=format!("GET {path} HTTP/1.0\r\nHost: {host}:{}\r\nUser-Agent: DevilTalk/0.4\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",peer.port);
        let mut session=if secure{Some(crate::tls::Session::new(host)?)}else{None};
        let mut socket=tcp::Socket::new(tcp::SocketBuffer::new(vec![0;5840]),tcp::SocketBuffer::new(vec![0;4096]));
        socket.connect(self.iface.context(),peer,self.port).map_err(|_|INVALID)?;
        let mut set=SocketSet::new(vec![]);
        let h=set.add(socket);
        let mut reply=vec![0;crate::http::WIRE];
        let (mut sent,mut used)=(0,0);
        let closed=loop{
            self.poll(&mut set).await?;
            let sock=set.get_mut::<tcp::Socket>(h);
            let done=if let Some(tls)=session.as_mut(){
                tls.step(sock,request.as_bytes(),&mut reply,&mut used)?
            }else{
                if sock.can_send() && sent<request.len(){
                    sent+=sock.send_slice(&request.as_bytes()[sent..]).map_err(|_|FAILED)?;
                }
                if sock.can_recv(){used+=sock.recv_slice(&mut reply[used..]).map_err(|_|FAILED)?;}
                false
            };
            if self.downloading {crate::downloads::progress(used);}
            let fin=matches!(sock.state(),tcp::State::CloseWait|tcp::State::TimeWait) && !sock.can_recv();
            if done || used==reply.len() || fin || !sock.is_active(){
                if used==reply.len(){sock.abort();}else{sock.close();}
                self.poll(&mut set).await?;
                break done || (!secure && fin);
            }
        };
        if used==0{return Err(b"connection closed");}
        let parsed=crate::http::parse(&mut reply[..used],closed)?;
        self.result.line(&reply[..parsed.status],CYAN);
        self.result.complete=parsed.ok && parsed.complete;
        reply.copy_within(parsed.start..parsed.end,0);
        reply.truncate(parsed.end-parsed.start);
        for line in reply.chunks(27).take(3){self.result.line(line,WHITE);}
        self.result.body=reply;
        Ok(())
    }

    async fn request(&mut self, cmd: &[u8], arg: &[u8]) -> Result<()> {
        if cmd==b"dhcp" {
            self.result.line(format!("DHCP {}",self.local).as_bytes(),CYAN);
            return Ok(());
        }
        let arg = core::str::from_utf8(arg).map_err(|_| INVALID)?;
        let (host, rest) = arg.split_once(' ').unwrap_or((arg, ""));
        if cmd == b"resolve" {
            if !rest.is_empty() { return Err(INVALID); }
            let ip = self.address(host).await?;
            self.result.line(format!("{ip}").as_bytes(), CYAN);
            return Ok(());
        }
        let (port, body) = if matches!(cmd,b"get"|b"https") && (rest.starts_with('/') || rest.is_empty()) {
            (if cmd==b"https"{443}else{80}, rest)
        } else {
            let (p, body) = rest.split_once(' ').unwrap_or((rest, ""));
            (p.parse::<u16>().ok().filter(|&v| v > 0).ok_or(INVALID)?, body)
        };
        let addr = self.address(host).await?;
        let IpAddress::Ipv4(v4) = addr;
        if v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() || v4.is_loopback()
            || self.local==v4 || matches!(v4.octets(), [10,0,2,0|255]) { return Err(INVALID); }
        let peer = IpEndpoint::new(addr, port);
        if cmd == b"udp" { self.udp(peer, body.as_bytes()).await }
        else { self.http(peer, host, if body.is_empty() { "/" } else { body },cmd==b"https").await }
    }
}

use core::{task::Poll, sync::atomic::{AtomicBool, AtomicU64, Ordering::*}};
use futures_util::task::AtomicWaker;
use spin::Mutex;

struct Reply { complete:bool, body:alloc::vec::Vec<u8>, rows:[([u8;27],u8);4], used:usize }
impl Reply {
    const fn new()->Self { Self {complete:false,body:alloc::vec::Vec::new(),rows:[([0;27],0);4],used:0} }
    fn line(&mut self,bytes:&[u8],color:u8) {
        if self.used==4 {return;}
        let n=bytes.len().min(27);
        self.rows[self.used].0[..n].copy_from_slice(&bytes[..n]);
        self.rows[self.used].1=color;
        self.used+=1;
    }
    fn show(&self) {
        crate::shell::clear_output();
        if self.used==0 {out(b"no reply yet",WHITE);}
        for (row,col) in &self.rows[..self.used] {out(row,*col);}
        crate::mouse::redraw();
    }
}

struct Job {download:bool,web:bool, cmd:&'static [u8], data:[u8;crate::reader::LIMIT], len:usize, epoch:u64, sequence:u64}
static QUEUE:Mutex<Option<Job>>=Mutex::new(None);
static LAST:Mutex<Reply>=Mutex::new(Reply::new());
static BUSY:AtomicBool=AtomicBool::new(false);
static DHCP:AtomicBool=AtomicBool::new(false);
static EPOCH:AtomicU64=AtomicU64::new(0);
static COMMAND:AtomicU64=AtomicU64::new(0);
static WAKE:AtomicWaker=AtomicWaker::new();

pub fn on_tick() { if BUSY.load(Relaxed) { WAKE.wake(); } }
pub fn new_command() { COMMAND.fetch_add(1,Relaxed); }

static ELAPSED:AtomicU64=AtomicU64::new(0);
static REQUESTS:AtomicU64=AtomicU64::new(0);
static ERRORS:AtomicU64=AtomicU64::new(0);
pub fn busy()->bool{BUSY.load(Acquire)}
pub fn cancel(){
    EPOCH.fetch_add(1,AcqRel);
    WAKE.wake();
}
pub fn disable() {
    crate::downloads::clear();
    REQUESTS.store(0,Release);
    ERRORS.store(0,Release);
    ELAPSED.store(0,Release);
    crate::web::clear();
    CARD.lock().enabled=false;
    DHCP.store(false,Release);
    EPOCH.fetch_add(1,AcqRel);
    *LAST.lock()=Reply::new();
    WAKE.wake();
}

pub async fn worker() {
    loop {
        let job=core::future::poll_fn(|cx| {
            WAKE.register(cx.waker());
            match QUEUE.lock().take() {Some(j)=>Poll::Ready(j),None=>Poll::Pending}
        }).await;
        let started=ticks();
        let dynamic=job.cmd==b"dhcp" || DHCP.load(Acquire);
        let link=Link::new(&mut CARD.lock(),job.epoch,dynamic);
        let result=async {
            let mut link=link?;
            link.downloading=job.download;
            if dynamic {link.configure().await?;}
            link.request(job.cmd,&job.data[..job.len]).await?;
            Ok::<Reply,&'static [u8]>(link.result)
        }.await;
        if job.epoch==EPOCH.load(Acquire) && crate::shell::operator_active() {
            ELAPSED.store(ticks().saturating_sub(started)*55,Release);
            REQUESTS.fetch_add(1,AcqRel);
            if result.is_err(){ERRORS.fetch_add(1,AcqRel);}
            let code=match job.cmd {b"udp"=>2,b"get"|b"https"=>3,b"dhcp"=>6,_=>4};
            audit::record(audit::LINK,0,if result.is_ok(){code}else{5});
            let failure=result.as_ref().err().copied();
            let response=match result {
                Ok(r)=>{
                    if job.cmd==b"dhcp" {DHCP.store(true,Release);}
                    r
                }
                Err(e)=>{let mut r=Reply::new();r.line(e,RED);r}
            };
            // Avoid overwriting a newer command, including a password prompt.
            if job.download {
                let data=if let Some(e)=failure {Err(e)}
                    else if response.complete {Ok(response.body.as_slice())}
                    else {Err(&b"Need complete HTTP 200"[..])};
                crate::downloads::finish(data);
            } else if job.web {
                let status=&response.rows[0].0;
                let len=status.iter().position(|&c|c==0).unwrap_or(status.len());
                crate::web::finish(&status[..len],&response.body);
            } else {
                if job.sequence==COMMAND.load(Relaxed) && !crate::shell::auth_prompt() {
                    response.show();
                }
                *LAST.lock()=response;
            }
        }
        BUSY.store(false,Release);
        crate::downloads::pump();
        crate::mouse::redraw();
    }
}

pub fn command(cmd: &[u8], arg: &[u8], operator: bool) {
    let mut card = CARD.lock();
    if cmd == b"wan" && arg.is_empty() {
        if !card.present() { out(b"RTL8139 absent", RED); return; }
        out(if card.enabled { b"RTL8139 on" } else { b"RTL8139 off" }, CYAN);
        out(if DHCP.load(Acquire) {b"DHCP per request"} else {b"10.0.2.15/24 gw 10.0.2.2"}, WHITE);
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
            b"stats"=>{
                out(&label_num(b"requests ",REQUESTS.load(Acquire)),CYAN);
                out(&label_num(b"errors ",ERRORS.load(Acquire)),WHITE);
                out(&label_num(b"last ms ",ELAPSED.load(Acquire)),WHITE);
                out(if busy(){b"transfer active"}else{b"idle"},WHITE);
                return;
            }
            b"on" if audit::board(|b|b.lockdown)=>{
                audit::record(audit::SESSION,0,3);out(b"WAN locked by policy",RED);return;
            }
            b"on" => {card.enabled = true; DHCP.store(false,Release);},
            b"off" => {
                drop(card);
                disable();
                audit::record(audit::LINK,0,0);
                out(b"RTL8139 off",CYAN);
                return;
            },
            _ => { out(b"wan on | off | stats", RED); return; }
        }
        audit::record(audit::LINK, 0, card.enabled as u64);
        out(if card.enabled { b"RTL8139 on" } else { b"RTL8139 off" }, CYAN);
        return;
    }
    if !card.enabled { out(b"network disabled", RED); return; }
    drop(card);
    if cmd==b"reply" {
        if BUSY.load(Acquire) {out(b"request pending",WHITE);}
        else {LAST.lock().show();}
        return;
    }
    match submit(cmd,arg,false) {
        Ok(())=>out(b"pending - use reply",WHITE),
        Err(e)=>out(e,RED),
    }
}

pub fn submit(cmd:&[u8],arg:&[u8],web:bool)->Result<()> {
    schedule(cmd,arg,web,false)
}

pub fn download(arg:&[u8],secure:bool)->Result<()>{
    schedule(if secure{b"https"}else{b"get"},arg,true,true)
}

fn schedule(cmd:&[u8],arg:&[u8],web:bool,download:bool)->Result<()> {
    if arg.len()>crate::reader::LIMIT || (!web && arg.len()>64) {return Err(INVALID);}
    if !crate::shell::operator_active() {return Err(b"operator only: login");}
    if audit::board(|b|b.lockdown){return Err(b"WAN locked by policy");}
    if !CARD.lock().enabled {return Err(b"run wan on in Terminal");}
    if BUSY.swap(true,AcqRel) {return Err(b"one request at a time");}
    let cmd:&'static [u8]=match cmd {b"udp"=>b"udp",b"get"=>b"get",b"https"=>b"https",b"dhcp"=>b"dhcp",_=>b"resolve"};
    let mut job=Job{download,web,cmd,data:[0;crate::reader::LIMIT],len:arg.len(),epoch:EPOCH.load(Acquire),sequence:COMMAND.load(Relaxed)};
    job.data[..arg.len()].copy_from_slice(arg);
    *QUEUE.lock()=Some(job);
    WAKE.wake();
    Ok(())
}
