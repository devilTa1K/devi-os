//! Session-local checks with explicit save/load to a private role home.
use crate::{audit, changes, files, shell::{self, label_num, out}, tree::{Tree,Node,N,FILE},
            CYAN, GRAY, RED, WHITE};
use sha2::{Digest,Sha256};
use spin::Mutex;

struct Snapshot {
    tree: Tree,
    marked: bool,
    checked: Option<u64>,
    count: [usize;3],
    message: &'static [u8],
}
static BASE: Mutex<Snapshot> = Mutex::new(Snapshot {
    tree:Tree::new(), marked:false, checked:None, count:[0;3], message:b"No baseline",
});

pub fn clear() {
    let mut s=BASE.lock();
    s.tree.nodes.fill(Node::EMPTY);
    s.marked=false;
    s.checked=None;
    s.count=[0;3];
    s.message=b"No baseline";
}

// Both entry points execute on the UI executor. Never hold any lock during
// user input. Only mark/check/diff hash data, never the periodic UI repaint.
fn scan(mark:bool, detail:Option<(usize,usize)>) -> (&'static [u8],bool) {
    let mut s=BASE.lock();
    if mark && s.marked {return (b"Reset before replacing",false);}
    if !mark && !s.marked {return (b"No baseline",false);}
    s.checked=None;
    let result:(&'static [u8],bool)=files::inspect_shared(|store,generation|{
        for (id,node) in store.tree.nodes.iter().enumerate().skip(1) {
            if node.kind!=FILE {continue;}
            let digest:[u8;32]=Sha256::digest(&store.data[id][..node.size as usize]).into();
            if digest!=node.digest {return (b"Data digest mismatch" as &[u8],false);}
        }
        s.count=[0;3];
        if mark {
            s.tree.nodes.copy_from_slice(&store.tree.nodes);
            s.marked=true;
            s.checked=Some(generation);
            return (b"Shared baseline saved",true);
        }
        let mut counts=[0;3];
        let mut index=0;
        changes::compare(&s.tree,&store.tree,|kind,t,id|{
            index+=1;
            counts[kind]+=1;
            if let Some((requested,page))=detail {
                if requested==index {
                    let mut path=[0;N*25];
                    let n=changes::path(t,id,&mut path);
                    if page*81>=n {out(b"No such path page",RED);return;}
                    let name:&[u8]=match kind {
                        changes::ADDED=>b"Added #", changes::REMOVED=>b"Removed #", _=>b"Changed #",
                    };
                    out(&label_num(name,index as u64),CYAN);
                    for line in path[page*81..n].chunks(27).take(3) {out(line,WHITE);}
                }
            }
        });
        s.count=counts;
        s.checked=Some(generation);
        if detail.is_some_and(|(i,_)| i>index) {out(b"No such change",RED);}
        if index==0 {(b"Shared files match",true)} else {(b"Shared changes found",true)}
    }).unwrap_or((b"Shared disk offline",false));
    s.message=result.0;
    result
}

fn parse_detail(arg:&[u8])->Option<(usize,usize)> {
    let mut fields=core::str::from_utf8(arg).ok()?.split_ascii_whitespace();
    let id=fields.next()?.parse::<usize>().ok()?;
    let page=fields.next().unwrap_or("1").parse::<usize>().ok()?;
    if id==0 || id>2*(N-1) || page==0 || page>20 || fields.next().is_some(){return None;}
    Some((id,page-1))
}

fn network()->(&'static [u8],u64,u64) {
    let card=crate::rtl::CARD.lock();
    let label:&[u8]=if !card.present(){b"Adapter absent"}
        else if card.enabled {b"Network enabled"} else {b"Network disabled"};
    (label,card.tx.sent,card.received)
}

// A fixed-length metadata snapshot, with no file payloads or absolute
// physical addresses. The checksum detects accidents, not malicious edits.
const END:usize=8+64*N;
fn persist(save:bool,name:&[u8])->crate::tree::Result<()> {
    let mut s=BASE.lock();
    if save {
        if !s.marked {return Err(b"No baseline");}
        return files::case_create(name,|buf|{
            buf[..8].copy_from_slice(b"DTSNAP01");
            for (node,row) in s.tree.nodes.iter().zip(buf[8..END].chunks_exact_mut(64)) {
                node.encode(row);
            }
            let digest=Sha256::digest(&buf[..END]);
            buf[END..END+32].copy_from_slice(&digest);
            Ok(END+32)
        });
    }
    if s.marked {return Err(b"Reset before replacing");}
    let result=files::case_read(name,|buf|{
        if buf.len()!=END+32 || &buf[..8]!=b"DTSNAP01" ||
                Sha256::digest(&buf[..END])[..]!=buf[END..] {
            return Err(b"Invalid saved baseline");
        }
        for (node,row) in s.tree.nodes.iter_mut().zip(buf[8..END].chunks_exact_mut(64)) {
            *node=Node::decode(row).ok_or(&b"Invalid saved node"[..])?;
        }
        if !s.tree.valid(){return Err(b"Invalid saved tree");}
        Ok(())
    });
    if result.is_err() {s.tree.nodes.fill(Node::EMPTY);return result;}
    s.marked=true;
    s.checked=None;
    s.count=[0;3];
    s.message=b"Loaded - check files";
    Ok(())
}

pub fn command(arg:&[u8],signed_in:bool) {
    let arg=arg.trim_ascii();
    if arg==b"help" {
        out(b"shield mark | check | reset",WHITE);
        out(b"shield diff N [page]",WHITE);
        out(b"shield save|load NAME",WHITE);
        out(b"alerts recent net verify",WHITE);
        return;
    }
    if !signed_in {
        audit::record(audit::SESSION,0,3);
        out(b"Login required for Shield",RED);
        return;
    }
    match arg {
        _ if arg.starts_with(b"save ") || arg.starts_with(b"load ")=>{
            let save=arg.starts_with(b"save ");
            match persist(save,arg[5..].trim_ascii()) {
                Ok(())=>out(if save {b"Baseline saved to home"} else {b"Baseline loaded"},CYAN),
                Err(msg)=>out(msg,RED),
            }
        }
        b"mark"|b"check"=>{
            let (message,ok)=scan(arg==b"mark",None);
            out(message,if ok {CYAN}else{RED});
            if ok && arg==b"check" {
                let counts=BASE.lock().count;
                for (name,n) in [(&b"Added "[..],counts[0]),(b"Changed ",counts[1]),(b"Removed ",counts[2])] {
                    out(&label_num(name,n as u64),WHITE);
                }
            }
        }
        b"reset"=>{clear();out(b"Baseline cleared",CYAN);}
        _ if arg.starts_with(b"diff ")=>{
            let Some(detail)=parse_detail(&arg[5..]) else {out(b"shield diff N [page]",RED);return;};
            let (msg,ok)=scan(false,Some(detail));
            if !ok {out(msg,RED);}
        }
        b"alerts"=>{
            let r=audit::review();
            out(&label_num(b"Denied ",r.denied as u64),WHITE);
            out(&label_num(b"Failed logins ",r.auth as u64),WHITE);
            out(&label_num(b"Process kills ",r.kills as u64),WHITE);
            out(&label_num(b"Invalid pointers ",r.pointers as u64),WHITE);
        }
        b"recent"=>{
            let r=audit::review();
            if r.recent[0].is_none(){out(b"No retained alerts",GRAY);}
            for line in r.recent.iter().flatten(){out(line,WHITE);}
        }
        b"net"=>{
            let (status,tx,rx)=network();
            out(status,CYAN);
            out(&label_num(b"Sent ",tx),WHITE);
            out(&label_num(b"Received ",rx),WHITE);
            out(&label_num(b"Recent net errors ",audit::review().failed_net as u64),WHITE);
        }
        b""|b"verify"=>{
            let (ok,n)=audit::verify_now();
            if ok {out(&label_num(b"Verified entries ",n),CYAN);}
            else {out(&label_num(b"Broken chain at ",n),RED);}
            let s=BASE.lock();
            out(if s.marked {b"Shared baseline set"} else {b"No baseline"},WHITE);
            out(b"shield help for commands",GRAY);
        }
        _=>out(b"Try shield help",GRAY),
    }
}

pub fn press(u:i32,v:i32) {
    if !shell::signed_in() || !(318..356).contains(&v){return;}
    if (20..224).contains(&u) {
        let (message,ok)=scan(true,None);
        if !ok {BASE.lock().message=message;}
    } else if (244..448).contains(&u) {
        let (message,ok)=scan(false,None);
        if !ok {BASE.lock().message=message;}
    }
}

pub fn draw(c:&mut crate::canvas::Canvas,x:i32,y:i32) {
    let (ink,accent,warn,panel)=(0xf1f5fd,0x62eed3,0xff907d,0x203047);
    if !shell::signed_in() {
        c.text(x+24,y+116,b"Sign in to use Shield",ink);
        c.text(x+24,y+158,b"Terminal: login or login analyst",accent);
        return;
    }
    let r=audit::review();
    let (status,tx,rx)=network();
    let state=audit::chain_sample();
    let label:&[u8]=match state {1=>b"Chain verified",2=>b"Chain BROKEN",_=>b"Checking chain"};
    c.text(x+22,y+88,label,if state==1{accent}else{warn});
    c.text(x+252,y+88,b"Retained",ink); c.number(x+382,y+88,r.retained as u64,ink);
    for (i,(name,value)) in [(&b"Denied"[..],r.denied),(b"Login fails",r.auth),
        (b"Kills",r.kills),(b"Bad pointers",r.pointers),(b"Net errors",r.failed_net)].iter().enumerate() {
        let u=x+22+230*(i%2) as i32;
        let v=y+115+26*(i/2) as i32;
        c.text(u,v,name,ink);c.number(u+150,v,*value as u64,if *value>0{warn}else{accent});
    }
    c.text(x+252,y+167,status,ink);
    c.text(x+22,y+194,b"TX",accent);c.number(x+58,y+194,tx,ink);
    c.text(x+252,y+194,b"RX",accent);c.number(x+288,y+194,rx,ink);
    let s=BASE.lock();
    let stale=s.checked.is_some() && files::inspect_shared(|_,g|g)!=s.checked;
    c.round(x+20,y+225,428,78,9,panel);
    let lamp=if stale || s.checked.is_none() || s.count!=[0;3] {warn} else {accent};
    c.round(x+424,y+239,12,12,6,lamp);
    c.text(x+34,y+236,if stale {b"Shared disk changed - check again"} else {s.message},ink);
    if !stale && s.checked.is_some() {
        for (i,name) in [&b"Added"[..],b"Changed",b"Removed"].iter().enumerate() {
            let u=x+34+i as i32*134;
            c.text(u,y+268,name,ink);
            c.number(u+85,y+268,s.count[i] as u64,if s.count[i]==0{accent}else{warn});
        }
    } else { c.text(x+34,y+268,b"Shared files only  /  session snapshot",accent); }
    for (u,name) in [(20,&b"Mark baseline"[..]),(244,b"Check files")] {
        c.round(x+u,y+318,204,38,8,accent);
        c.text(x+u+34,y+328,name,0x121e30);
    }
}
