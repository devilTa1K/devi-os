//! Journaled incident board, session-local console and read-only shared viewer.
use alloc::{format,string::String};
use core::fmt::Write;
use crate::{audit,canvas::Canvas,detection::{Graph,RULES,STATES,ROLES},evidence,
    files,interrupts::ticks,shell,tree::{N,FILE,Result}};
use sha2::{Digest,Sha256};
use spin::Mutex;

const BG:u32=0x080f1c;
const CARD:u32=0x203047;
const TEXT:u32=0xf1f5fd;
const DIM:u32=0xa4b6cc;
const CYAN:u32=0x62eed3;
const BLUE:u32=0x89bbff;
const WARN:u32=0xff907d;
const TABS:[&str;8]=["Overview","Traffic","Processes","Evidence","Incidents","Timeline","Alerts","DFIR"];
const PAGE:usize=70;

struct Exhibit {
    id:usize, generation:u64, size:usize, name:String, kind:&'static [u8],
    hash:[u8;64], offset:usize, lines:[[u8;27];10], detail:String,
}
struct View {
    query:crate::filters::Query, tab:usize, first:usize, selected:u64, page:usize,
    chart:Graph, file:Option<Exhibit>, message:String,
}
impl View {
    const fn new()->Self {
        Self{query:crate::filters::Query{group:0,tid:None,skip:0,since:0},tab:0,first:1,selected:0,page:0,chart:Graph::new(),file:None,message:String::new()}
    }
    fn select(&mut self,tab:usize) {
        self.tab=tab;
        self.page=0;
        self.message.clear();
        if tab==3 && self.file.is_none(){self.inspect(0,0);}
    }

    // Read and hash only on explicit selection. Never rehash a whole
    // volume on a mouse or clock repaint.
    fn inspect(&mut self,direction:i32,offset:usize) {
        let old=self.file.as_ref().map_or(0,|f|f.id);
        self.message.clear();
        self.file=files::inspect_shared(|s,generation|{
            let start=if direction==0 {0} else {1};
            let id=(start..start+N).map(|step|
                if direction<0 {(old+N-step)%N} else {(old+step)%N})
                .find(|&i|s.tree.nodes[i].kind==FILE)?;
            let node=s.tree.nodes[id];
            let data=&s.data[id][..node.size as usize];
            let digest:[u8;32]=Sha256::digest(data).into();
            if node.digest!=digest {self.message=String::from("Digest mismatch");return None;}
            let mut hash=[0;64];
            evidence::hex(&digest,&mut hash);
            let mut path=[0;N*25];
            let n=crate::changes::path(&s.tree,id,&mut path);
            let name=String::from(ascii(&path[..n]));
            let offset=if id==old && offset<data.len(){offset}else{0};
            let mut lines=[[b' ';27];10];
            for (i,part) in data[offset..].chunks(7).take(10).enumerate() {
                lines[i]=evidence::row((offset+7*i) as u16,part);
            }
            let kind=evidence::identify(data);
            let detail=if kind==b"Classic PCAP" {
                match evidence::pcap(data) {
                    Ok(r)=>format!("Frames {}   TCP {}   UDP {}   Other {}   Short {}",r.packets,r.tcp,r.udp,r.other,r.short),
                    Err(e)=>String::from(ascii(e)),
                }
            } else {String::new()};
            Some(Exhibit{id,generation,size:data.len(),name,kind,hash,offset,lines,detail})
        }).flatten();
    }
    fn copy(&self,name:&[u8])->Result<()> {
        let f=self.file.as_ref().ok_or(&b"Select a file"[..])?;
        files::inspect_shared(|s,generation|->Result<()>{
            if generation!=f.generation {return Err(b"Refresh evidence first");}
            let data=&s.data[f.id][..f.size];
            let mut digest=[0;64];
            evidence::hex(&Sha256::digest(data),&mut digest);
            if digest!=f.hash {return Err(b"Digest mismatch");}
            files::case_create(name,|dst|->Result<usize>{
                if data.len()>dst.len(){return Err(b"Copy limit 8192 bytes");}
                dst[..data.len()].copy_from_slice(data);
                Ok(data.len())
            })
        }).ok_or(&b"Shared volume offline"[..])?
    }

    fn report(&self,name:&[u8])->Result<()> {
        let role=shell::case_role().ok_or(&b"Login required"[..])?;
        let (ok,seq)=audit::verify_now();
        let (rows,dropped)=audit::incidents();
        let (state,rx,tx,received,sent)=network();
        let mut text=format!("DevilTalk SOC v1\nRole {}  Guest tick {}\nRetained chain {} {}\nAdapter {}  RX {} bytes / {} frames  TX {} bytes / {} frames\nIncident records evicted {}\n",
            ROLES[role],ticks(),if ok {"verified count"}else{"BROKEN sequence"},seq,state,rx,received,tx,sent,dropped);
        let (boot,strict,locked)=audit::board(|b|(b.boot,b.strict,b.lockdown));
        let _=writeln!(text,"Boot {} / strict {} / WAN locked {} / journal {}",boot,strict,locked,crate::ops::status());
        let query=self.query;
        let result=audit::search(query);
        let _=writeln!(text,"Filter {} thread {:?} since {} matches {} threads {} flagged {}",crate::filters::CATEGORIES[query.group],query.tid,query.since,result.total,result.threads,result.alerts);
        for h in result.hits.iter().flatten(){let _=writeln!(text,"seq {} tick {} {}",h.seq,h.tick,ascii(&h.line));}
        for r in rows.iter().filter(|r|r.id!=0) {
            let _=writeln!(text,"#{} {} | {} by {} at {} | hits {} ticks {}-{} latest seq {} tid {} boot {} updated boot {}",
                r.id,RULES[r.rule],STATES[r.state],ROLES[r.owner],r.updated,r.hits,r.first,r.last,r.seq,r.tid,r.boot,r.update_boot);
        }
        text.push_str("Recent process records (guest ticks)\n");
        for (tick,line) in audit::activity().iter().flatten(){let _=writeln!(text,"{} {}",tick,ascii(line));}
        if let Some(f)=&self.file {
            let _=writeln!(text,"Last inspected shared path {}\nGeneration {}  Bytes {}  Signature {}\nSHA-256 {}\n{}",
                f.name,f.generation,f.size,ascii(f.kind),ascii(&f.hash),f.detail);
        }
        files::case_create(name,|dst|->Result<usize>{
            if text.len()>dst.len(){return Err(b"Report full");}
            dst[..text.len()].copy_from_slice(text.as_bytes());
            Ok(text.len())
        })
    }
    fn save(&mut self,copy:bool){
        let name=if copy {format!("copy-{}.bin",ticks())}else{format!("soc-{}.txt",ticks())};
        let result=if copy {self.copy(name.as_bytes())}else{self.report(name.as_bytes())};
        self.message=match result {
            Ok(())=>format!("Saved in home /{}",name),
            Err(e)=>String::from(ascii(e)),
        };
    }
    fn action(&mut self,create:bool) {
        let (id,next)=if create {(0,0)} else {
            let (rows,_)=audit::incidents();
            let Some(r)=rows.iter().find(|r|r.id!=0 && r.id==self.selected) else {
                self.message=String::from("Select an incident first");return;
            };
            (r.id,(r.state+1)%3)
        };
        if let Some(id)=audit::incident_action(id,next) {
            let _=crate::ops::sync();
            self.selected=id;
            if create {self.page=0;}
            self.message=format!("Incident {} / {}",id,STATES[next]);
        } else {self.message=String::from("Selection expired");}
    }
}
static UI:Mutex<View>=Mutex::new(View::new());
pub fn clear(){*UI.lock()=View::new();crate::dfir::clear();}
fn ascii(s:&[u8])->&str {core::str::from_utf8(s).unwrap_or("?")}
fn network()->(&'static str,u64,u64,u64,u64) {
    let card=crate::rtl::CARD.lock();
    let label=if !card.present(){"Absent"}else if card.enabled{"Enabled"}else{"Disabled"};
    (label,card.rx_bytes,card.tx.tx_bytes,card.received,card.tx.sent)
}
fn manage(arg:&[u8])->Result<()> {
    use crate::shell::{out,label_num};
    use crate::{CYAN,RED,WHITE};
    let text=ascii(arg);
    let mut parts=text.split_ascii_whitespace();
    let action=parts.next().unwrap_or("");
    let value=parts.next().unwrap_or("");
    let role=shell::case_role().ok_or(&b"Login required"[..])?;
    if action=="find" {
        let q=crate::filters::Query::parse(&text[4..]).ok_or(&b"Bad search filter"[..])?;
        let r=audit::search(q);
        UI.lock().query=q;
        out(format!("Hits {} TIDs {} Flags {}",r.total,r.threads,r.alerts).as_bytes(),CYAN);
        for hit in r.hits.iter().flatten().take(3){out(&hit.line,if hit.alert{RED}else{WHITE});}
        return Ok(());
    }
    if parts.next().is_some(){return Err(b"Try soc help");}
    if action=="policy" && value.is_empty() {
        let (boot,strict,locked)=audit::board(|b|(b.boot,b.strict,b.lockdown));
        out(if strict{b"Detection strict"}else{b"Detection standard"},CYAN);
        out(if locked{b"WAN locked"}else{b"WAN policy normal"},WHITE);
        out(&label_num(b"SOC boot ",boot),WHITE);
        out(crate::ops::status().as_bytes(),WHITE);
        return Ok(());
    }
    if action=="read" && value.is_empty() {
        mark_read(role);
        out(b"Alerts marked read",CYAN);return Ok(());
    }
    if action=="sync" && value.is_empty() {
        crate::ops::sync()?;out(b"Incident database saved",CYAN);return Ok(());
    }
    if action=="help" {
        out(b"status policy lockdown sync",WHITE);
        out(b"hold /file vault N free N",WHITE);
        out(b"find GROUP [TID SKIP TICK]",WHITE);
        out(b"read export NAME",WHITE);return Ok(());
    }
    if !shell::operator_active() {
        audit::record(audit::SESSION,0,3);
        return Err(b"Operator required");
    }
    match (action,value) {
        ("policy","strict"|"standard")=>{
            let strict=value=="strict";
            audit::board(|b|b.policy(strict));
            audit::record(audit::SESSION,0,if strict {8}else{7});
            out(if strict{b"Detection strict"}else{b"Detection standard"},CYAN);
        }
        ("lockdown","on"|"off")=>{
            let lock=value=="on";
            audit::board(|b|{b.lockdown=lock;b.revision+=1;});
            if lock {crate::wan::disable();}
            audit::record(audit::SESSION,0,if lock{10}else{11});
            out(if lock {b"WAN locked"} else {b"WAN lock cleared"},CYAN);
        }
        ("hold",path)=>{
            let id=files::quarantine(path.as_bytes())?;
            UI.lock().file=None;
            audit::record(audit::SESSION,0,100+id as u64);
            out(&label_num(b"Quarantined slot ",id as u64),CYAN);
            return Ok(());
        }
        ("vault"|"free",slot)=>{
            let id=slot.parse::<usize>().map_err(|_|&b"Use slot 1 to 8"[..])?;
            if action=="vault" {return crate::ops::show(id);}
            crate::ops::restore(id)?;
            audit::record(audit::SESSION,0,200+id as u64);
            out(b"Shared file restored",CYAN);
            return Ok(());
        }
        _=>return Err(b"Try soc help"),
    }
    if crate::ops::sync().is_err(){out(b"RAM only - not saved",RED);}
    Ok(())
}

fn mark_read(role:usize) {
    audit::board(|b|{b.seen[role-1]=b.revision;b.revision+=1;});
    audit::record(audit::SESSION,0,9);
    let _=crate::ops::sync();
}

pub fn notifications(){
    if shell::signed_in(){UI.lock().select(6);}
}

pub fn command(arg:&[u8],signed_in:bool){
    if !signed_in {
        audit::record(audit::SESSION,0,3);
        shell::out(b"Login required for SOC",crate::RED);
        return;
    }
    let arg=arg.trim_ascii();
    if arg==b"dfir" {UI.lock().select(7);crate::gui::open_soc();}
    else if arg.is_empty(){crate::gui::open_soc();}
    else if let Some(name)=arg.strip_prefix(b"export ") {
        match UI.lock().report(name.trim_ascii()) {
            Ok(())=>shell::out(b"SOC report saved to home",crate::CYAN),
            Err(e)=>shell::out(e,crate::RED),
        }
    } else if arg==b"status" {
        let (rows,dropped)=audit::incidents();
        let active=rows.iter().filter(|r|r.id!=0 && r.state!=2).count();
        shell::out(&shell::label_num(b"Active incidents ",active as u64),crate::CYAN);
        shell::out(&shell::label_num(b"Evicted ",dropped),crate::WHITE);
        for r in rows.iter().filter(|r|r.id!=0).take(2){shell::out(RULES[r.rule].as_bytes(),crate::WHITE);}
    } else if let Err(e)=manage(arg){shell::out(e,crate::RED);}
}
pub fn key(c:char){
    if !shell::signed_in(){return;}
    match c {
        '1'..='8'=>UI.lock().select(c as usize-'1' as usize),
        'e'=>UI.lock().save(false),
        _=>{}
    }
}
pub fn press(u:i32,v:i32){
    if !shell::signed_in(){return;}
    let mut ui=UI.lock();
    if (52..92).contains(&v) && (20..916).contains(&u) && (u-20)%112<106 {
        ui.select(((u-20)/112) as usize);return;
    }
    if (544..580).contains(&v) && (734..920).contains(&u){ui.save(false);return;}
    if ui.tab==7 {
        if crate::dfir::click(u,v){ui.select(3);}
        return;
    }
    if ui.tab==5 && (171..444).contains(&v) && (24..914).contains(&u){
        if let Some(h)=audit::search(ui.query).hits[((v-171)/39) as usize] {
            ui.query.tid=Some(h.tid);ui.query.skip=0;
        }
        return;
    }
    if ui.tab==6 && (157..445).contains(&v) && (24..914).contains(&u){
        let mut rows=audit::incidents().0;
        rows.sort_unstable_by_key(|r|core::cmp::Reverse(r.stamp));
        let id=rows[ui.page*6+((v-157)/48) as usize].id;
        if id!=0 {
            if let Some(pos)=audit::incidents().0.iter().position(|r|r.id==id){
                ui.select(4);ui.page=pos/6;ui.selected=id;
            }
        }
        return;
    }
    if ui.tab==4 && (157..445).contains(&v) && (24..914).contains(&u){
        let row=ui.page*6+((v-157)/48) as usize;
        ui.selected=audit::incidents().0[row].id;
        ui.message.clear();
        return;
    }
    if !(482..522).contains(&v) || !(24..914).contains(&u) || (u-24)%178>=168 {return;}
    let btn=(u-24)/178;
    match ui.tab {
        0 if btn==0=>ui.select(4),
        2 if btn==0=>ui.first=crate::scheduler::process_page(ui.first)[3].map_or(1,|p|p.0),
        2 if btn==1=>ui.first=1,
        3=>{
            let offset=ui.file.as_ref().map_or(0,|f|f.offset);
            match btn {
                0=>ui.inspect(-1,0), 1=>ui.inspect(1,0),
                2=>ui.inspect(0,offset.saturating_sub(PAGE)),
                3=>ui.inspect(0,offset+PAGE),
                _=>ui.save(true),
            }
        }
        5=>match btn {
            0=>{ui.query.group=(ui.query.group+1)%crate::filters::CATEGORIES.len();ui.query.skip=0;}
            1=>ui.query.skip=ui.query.skip.saturating_sub(7),
            2=>if ui.query.skip+7<audit::search(ui.query).total {ui.query.skip+=7;},
            3=>ui.query=crate::filters::Query::default(),
            4=>ui.save(false),
            _=>{}
        }
        6=>match btn {
            0=>if let Some(role)=shell::case_role(){mark_read(role);ui.message=String::from("Alerts marked read");},
            1=>ui.page=1-ui.page,
            2=>ui.select(4),
            _=>{}
        }
        4=>match btn {
            0=>ui.action(true),1=>ui.action(false),2=>{ui.page=1-ui.page;ui.selected=0;ui.message.clear();},_=>{}
        }
        _=>{}
    }
}

pub fn draw(c:&mut Canvas,x:i32,y:i32) {
    if !shell::signed_in(){
        c.text(x+42,y+118,b"Security Operations Center",CYAN);
        c.text(x+42,y+165,b"Press Esc, sign in with login or login analyst, then enter soc.",TEXT);
        return;
    }
    let mut ui=UI.lock();
    let (state,rx,tx,received,sent)=network();
    ui.chart.sample(ticks(),rx,tx);
    let (rows,dropped)=audit::incidents();
    let button=|c:&mut Canvas,k:i32,name:&str|{
        let u=x+24+178*k;
        c.round(u,y+482,168,40,8,CARD);
        c.text(u+84-name.len() as i32*5,y+493,name.as_bytes(),CYAN);
    };
    let line=|c:&mut Canvas,u:i32,v:i32,t:&str,col|c.text(x+u,y+v,t.as_bytes(),col);
    for (i,label) in TABS.iter().enumerate() {
        let u=20+i as i32*112;
        let active=ui.tab==i;
        c.round(x+u,y+52,106,40,8,if active{CYAN}else{CARD});
        line(c,u+53-label.len() as i32*5,63,label,if active{BG}else{TEXT});
    }
    let chain=audit::chain_sample();
    let active=rows.iter().filter(|r|r.id!=0 && r.state!=2).count();
    match ui.tab {
        7=>crate::dfir::draw(c,x,y),
        0=>{
            let r=audit::review();
            for (i,(title,value,col)) in [
                ("AUDIT CHAIN",String::from(match chain{1=>"Verified",2=>"Broken",_=>"Checking"}),if chain==1{CYAN}else{WARN}),
                ("ACTIVE CASES",format!("{}",active),if active>0{WARN}else{CYAN}),
                ("RTL8139",String::from(state),BLUE),
                ("LOG WINDOW",format!("{} / 64",r.retained),TEXT)
            ].iter().enumerate(){
                let u=24+i as i32*224;
                c.round(x+u,y+118,214,90,10,CARD);
                line(c,u+16,132,title,DIM);line(c,u+16,169,value,*col);
            }
            line(c,28,235,"Retained events",TEXT);
            line(c,462,235,"Newest incidents",TEXT);
            for (i,(label,count)) in [("Denied operations",r.denied),("Failed logins",r.auth),
                ("Process kills",r.kills),("Invalid pointers",r.pointers),("Network errors",r.failed_net)].iter().enumerate(){
                let v=272+i as i32*38;
                line(c,28,v,label,DIM);
                c.number(x+360,y+v,*count as u64,if *count!=0 {WARN}else{CYAN});
                if rows[i].id!=0 {
                    line(c,462,v,RULES[rows[i].rule],TEXT);
                    line(c,790,v,STATES[rows[i].state],if rows[i].state==2 {CYAN}else{WARN});
                }
            }
            if rows[0].id==0 {line(c,462,272,"No rules triggered",DIM);}
            button(c,0,"Triage");
            line(c,220,493,"Boot demos can trigger review. Confirm before acting.",DIM);
        }
        1=>{
            let last=ui.chart.points[35];
            line(c,28,122,"Guest Ethernet    /    sampled bytes per second",TEXT);
            line(c,784,122,state,CYAN);
            line(c,28,162,&format!("RX  {} B/s",last.rx),CYAN);
            line(c,474,162,&format!("TX  {} B/s",last.tx),BLUE);
            c.round(x+24,y+196,884,184,10,BG);
            let peak=ui.chart.points.iter().map(|r|r.rx.max(r.tx)).max().unwrap_or(0).max(1);
            for i in 0..4 {c.fill(x+36,y+218+i*48,858,1,CARD);}
            for (i,p) in ui.chart.points.iter().enumerate() {
                for (dx,n,col) in [(0,p.rx,CYAN),(10,p.tx,BLUE)] {
                    let h=(n.saturating_mul(144)/peak) as i32;
                    if h>0 {c.fill(x+38+i as i32*24+dx,y+362-h,8,h,col);}
                }
            }
            line(c,28,396,&format!("Chart scale 0 - {} B/s     /     newest at right",peak),DIM);
            line(c,28,433,&format!("RX  {} bytes    {} frames",rx,received),CYAN);
            line(c,28,465,&format!("TX  {} bytes    {} frames",tx,sent),BLUE);
            line(c,28,501,"Counters since boot. No packet contents are recorded.",DIM);
        }
        2=>{
            line(c,28,120,"Live user threads",TEXT);
            line(c,28,158,"TID          PROGRAM                       CAPABILITY MASK",DIM);
            let page=crate::scheduler::process_page(ui.first);
            for (i,&(tid,p,mask)) in page[..3].iter().flatten().enumerate(){
                let v=194+48*i as i32;
                let name=crate::programs::PROGRAMS.get(p as usize)
                    .map_or(if p==crate::dpm::PROCESS {&b"disk app"[..]}else{&b"boot demo"[..]},|p|p.name);
                c.round(x+24,y+v-8,884,36,6,CARD);
                c.number(x+32,y+v,tid as u64,CYAN);
                c.text(x+158,y+v,name,TEXT);
                c.number(x+458,y+v,mask as u64,BLUE);
            }
            if page[0].is_none(){line(c,28,194,"No live threads on this page",DIM);}
            line(c,28,340,"Recent lifecycle events / guest ticks",DIM);
            let log=audit::activity();
            for (i,(tick,event)) in log.iter().flatten().enumerate(){
                let u=x+28+(i/3) as i32*446;
                let v=y+370+(i%3) as i32*30;
                c.number(u,v,*tick,BLUE);c.text(u+156,v,event,TEXT);
            }
            button(c,0,if page[3].is_some(){"Next page"}else{"First page"});
            button(c,1,"Reset view");
        }
        3=>{
            if let Some(f)=&ui.file {
                let current=files::inspect_shared(|_,g|g)==Some(f.generation);
                let path=if f.name.len()>81 {&f.name[f.name.len()-81..]}else{&f.name};
                line(c,28,114,path,CYAN);
                line(c,28,146,&format!("{} bytes / {} / inode {} / generation {}",f.size,ascii(f.kind),f.id,f.generation),DIM);
                c.round(x+24,y+184,338,270,8,BG);
                for (i,row) in f.lines.iter().enumerate(){c.text(x+44,y+197+i as i32*25,row,TEXT);}
                line(c,388,190,"SHA-256",BLUE);
                for (i,part) in f.hash.chunks(32).enumerate(){c.text(x+388,y+222+24*i as i32,part,TEXT);}
                line(c,388,292,if current{"Shared snapshot / read only"}else{"Stale snapshot / reselect file"},if current{CYAN}else{WARN});
                if f.size==0 {line(c,388,326,"Empty file",DIM);}
                else {line(c,388,326,&format!("Showing bytes {} to {}",f.offset,(f.offset+PAGE).min(f.size)-1),DIM);}
                for (i,part) in f.detail.as_bytes().chunks(50).enumerate(){c.text(x+388,y+366+24*i as i32,part,BLUE);}
                line(c,388,437,"Copies go to your home. Limit 8192 bytes.",DIM);
            } else {line(c,28,140,"No shared exhibit. Select Next file to rescan.",DIM);}
            for (i,name) in ["Prev file","Next file","Back 70","Forward 70","Copy home"].iter().enumerate(){button(c,i as i32,name);}
        }
        5=>{
            let q=ui.query;
            let result=audit::search(q);
            let tid=q.tid.map_or(String::from("all"),|t|format!("{}",t));
            line(c,28,108,&format!("{} / TID {} / since {} / {} hits / {} threads / {} flags",
                crate::filters::CATEGORIES[q.group],tid,q.since,result.total,result.threads,result.alerts),CYAN);
            line(c,28,142,"SEQUENCE        TICKS          EVENT AND THREAD              RELATIVE TIME",DIM);
            let newest=result.hits[0].map_or(0,|h|h.tick);
            let oldest=result.hits.iter().flatten().last().map_or(0,|h|h.tick);
            for (i,h) in result.hits.iter().flatten().enumerate(){
                let v=171+i as i32*39;
                let col=if h.alert {WARN}else{BLUE};
                c.round(x+24,y+v,886,34,5,CARD);
                c.number(x+36,y+v+8,h.seq,TEXT);
                c.number(x+185,y+v+8,h.tick,BLUE);
                c.text(x+338,y+v+8,&h.line,col);
                c.fill(x+625,y+v+17,256,1,DIM);
                let pos=(h.tick.saturating_sub(oldest)*244/newest.saturating_sub(oldest).max(1)) as i32;
                c.round(x+625+pos,y+v+11,12,12,6,col);
            }
            line(c,28,451,&format!("Skip {} / click a row to filter its thread / newest first",q.skip),DIM);
            for (i,t) in ["Category","Newer","Older","Clear filter","Save view"].iter().enumerate(){button(c,i as i32,t);}
        }
        6=>{
            let Some(role)=shell::case_role() else{return;};
            let (seen,strict,lock,boot)=audit::board(|b|(b.seen[role-1],b.strict,b.lockdown,b.boot));
            let mut sorted=rows;
            sorted.sort_unstable_by_key(|r|core::cmp::Reverse(r.stamp));
            let unread=rows.iter().filter(|r|r.stamp>seen).count();
            line(c,28,112,&format!("{} unread / {} / WAN {} / Boot {} / {}",unread,
                if strict{"Strict"}else{"Standard"},if lock{"locked"}else{"normal"},boot,crate::ops::status()),CYAN);
            for i in 0..6 {
                let r=sorted[ui.page*6+i];
                if r.id==0 {break;}
                let v=157+i as i32*48;
                c.round(x+24,y+v,890,42,6,CARD);
                let col=if r.stamp>seen {WARN}else{DIM};
                c.round(x+40,y+v+16,10,10,5,col);
                line(c,66,v+12,&format!("#{}  {}",r.id,RULES[r.rule]),TEXT);
                line(c,390,v+12,STATES[r.state],col);
                line(c,536,v+12,&format!("Boot {} / tick {}",r.boot,r.last),DIM);
            }
            if sorted[ui.page*6].id==0 {line(c,28,178,"No notifications on this page",DIM);}
            line(c,28,451,"Newest updates first / click an alert to review the incident",DIM);
            button(c,0,"Mark all read");button(c,1,if ui.page==0{"Next page"}else{"First page"});button(c,2,"All cases");
        }
        _=>{
            line(c,28,116,"ID       RULE                     HITS    TID     LAST TICK      STATE      BY",DIM);
            for i in 0..6 {
                let r=rows[ui.page*6+i];
                if r.id==0 {break;}
                let v=157+i as i32*48;
                let selected=r.id==ui.selected;
                c.round(x+24,y+v,890,43,7,if selected{0x31435d}else{CARD});
                if selected {c.fill(x+24,y+v+5,4,33,CYAN);}
                c.number(x+36,y+v+12,r.id,CYAN);
                line(c,118,v+12,RULES[r.rule],TEXT);
                c.number(x+370,y+v+12,r.hits,TEXT);
                c.number(x+450,y+v+12,r.tid as u64,DIM);
                c.number(x+530,y+v+12,r.last,BLUE);
                line(c,678,v+12,STATES[r.state],if r.state==2 {CYAN}else{WARN});
                line(c,788,v+12,ROLES[r.owner],TEXT);
            }
            if rows[ui.page*6].id==0 {line(c,28,175,"No incidents on this page",DIM);}
            line(c,28,451,&format!("Page {} of 2    /    evicted {}    /    select a row to update",ui.page+1,dropped),DIM);
            button(c,0,"New review");
            let state=rows.iter().find(|r|r.id!=0 && r.id==ui.selected).map(|r|r.state);
            button(c,1,match state {Some(0)=>"Assign to me",Some(1)=>"Resolve",Some(2)=>"Reopen",_=>"Select row"});
            button(c,2,if ui.page==0{"Next page"}else{"First page"});
        }
    }
    c.fill(x+24,y+533,890,1,CARD);
    if ui.message.is_empty(){
        line(c,28,555,"1-8 tabs    /    E export    /    Esc terminal",DIM);
    }else{line(c,28,555,&ui.message,CYAN);}
    line(c,620,555,crate::ops::status(),if crate::ops::status()=="Saved" {CYAN}else{WARN});
    c.round(x+734,y+544,186,36,8,CYAN);
    line(c,761,553,"Export report",BG);
}
