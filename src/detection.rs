//! Bounded rules over recorded guest events. Runs under the audit lock.
//! No allocation, disk access, UI calls or additional locks on this path.
pub const LIMIT:usize=12;
pub const RULES:[&str;9]=["Login failures","Denied burst","Network failures",
    "Invalid pointer","Protection fault","Audit chain broken","Manual review","File activity spike","Network spike"];
pub const STATES:[&str;3]=["Open","Assigned","Resolved"];
pub const ROLES:[&str;3]=["System","Operator","Analyst"];
const WINDOW:u64=18*60;

#[derive(Clone,Copy)]
pub struct Incident {
    pub update_boot:u64, pub boot:u64, pub stamp:u64, pub id:u64, pub rule:usize, pub seq:u64, pub tid:u8, pub hits:u64,
    pub first:u64, pub last:u64, pub state:usize, pub owner:usize, pub updated:u64,
}
const EMPTY:Incident=Incident{update_boot:0,boot:0,stamp:0,id:0,rule:0,seq:0,tid:0,hits:0,first:0,last:0,state:0,owner:0,updated:0};

pub struct Board {
    pub rows:[Incident;LIMIT],
    pub dropped:u64,
    serial:u64,
    pub boot:u64,
    pub revision:u64,
    pub strict:bool,
    pub lockdown:bool,
    pub seen:[u64;2],
    activity:[Activity;2],
    bursts:[[u64;5];3],
    used:[usize;3],
    broken:bool,
}

impl Board {
    pub const fn new()->Self{
        Self{boot:1,revision:1,strict:false,lockdown:false,seen:[0;2],activity:[Activity::new();2],rows:[EMPTY;LIMIT],dropped:0,serial:0,bursts:[[0;5];3],used:[0;3],broken:false}
    }

    pub fn event(&mut self,rule:usize,seq:u64,tid:u8,tick:u64)->u64 {
        let mut hits=1;
        let mut first=tick;
        if rule<3 {
            let n=if self.strict {[2,3,2][rule]}else{[3,5,3][rule]};
            let times=&mut self.bursts[rule][..n];
            times.rotate_left(1);
            times[n-1]=tick;
            self.used[rule]=(self.used[rule]+1).min(n);
            if self.used[rule]<n || tick.saturating_sub(times[0])>WINDOW {return 0;}
            hits=n as u64;
            first=times[0];
        }
        self.revision+=1;
        // Track the most recent triggering event. Never reopen a resolved
        // record implicitly. Manual cases always have their own identity.
        if rule!=6 {
            if let Some(row)=self.rows.iter_mut().find(|r|r.id!=0 && r.boot==self.boot && r.rule==rule
                && r.state!=2 && tick.saturating_sub(r.last)<=WINDOW && (rule<3 || r.tid==tid)) {
                row.stamp=self.revision;row.last=tick;row.seq=seq;row.tid=tid;row.hits=row.hits.saturating_add(1);
                return row.id;
            }
        }
        let slot=self.rows.iter().enumerate().rposition(|(i,r)|r.id==0 || (i>=LIMIT-3 && r.state==2)).unwrap_or(LIMIT-1);
        if self.rows[slot].id!=0 {self.dropped+=1;}
        self.rows[..=slot].rotate_right(1);
        self.serial+=1;
        self.rows[0]=Incident{update_boot:self.boot,boot:self.boot,stamp:self.revision,id:self.serial,rule,seq,tid,first,last:tick,hits,updated:tick,..EMPTY};
        self.serial
    }

    pub fn observe(&mut self,channel:usize,seq:u64,tick:u64) {
        if self.activity[channel].observe(tick,self.strict) {
            self.event(7+channel,seq,0,tick);
        }
    }

    pub fn policy(&mut self,strict:bool){
        if self.strict==strict{return;}
        self.strict=strict;
        self.used=[0;3];
        self.bursts=[[0;5];3];
        self.activity=[Activity::new();2];
        self.revision+=1;
    }

    pub fn chain(&mut self,ok:bool,seq:u64,tick:u64){
        if !ok && !self.broken {self.event(5,seq,0,tick);}
        self.broken=!ok;
    }

    pub fn transition(&mut self,id:u64,state:usize,role:usize,tick:u64)->bool {
        if id==0 || state>=STATES.len() || !(1..ROLES.len()).contains(&role){return false;}
        let Some(r)=self.rows.iter_mut().find(|r|r.id==id) else {return false;};
        if !matches!((r.state,state),(0,1)|(1,2)|(2,0)){return false;}
        self.revision+=1;
        r.stamp=self.revision;
        r.update_boot=self.boot;
        r.state=state;r.owner=role;r.updated=tick;
        true
    }
}

#[derive(Clone,Copy,Default)]
pub struct Rate {pub rx:u64,pub tx:u64}
pub struct Graph {
    pub points:[Rate;36],
    prev:Option<(u64,u64,u64)>,
}
impl Graph {
    pub const fn new()->Self{Self{points:[Rate{rx:0,tx:0};36],prev:None}}
    pub fn sample(&mut self,tick:u64,rx:u64,tx:u64){
        if let Some((at,a,b))=self.prev {
            let dt=tick.saturating_sub(at);
            if dt<12 {return;}
            self.points.rotate_left(1);
            let rate=|v:u64|v.saturating_mul(1_193_182)/dt/65536;
            self.points[35]=Rate{rx:rate(rx.saturating_sub(a)),tx:rate(tx.saturating_sub(b))};
        }
        self.prev=Some((tick,rx,tx));
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn burst_boundary_and_expiry(){
        let mut b=Board::new();
        for t in [0,1,WINDOW+1] {assert_eq!(b.event(0,1,0,t),0);}
        assert_eq!(b.event(0,2,0,WINDOW+2),0);
        assert_eq!(b.event(0,3,0,WINDOW+3),1);
        assert_eq!(b.rows[0].hits,3);
        assert_eq!(b.event(0,4,0,WINDOW+4),1);
        assert_eq!(b.rows[0].hits,4);
        for i in 0..4 {assert_eq!(b.event(1,i,1,i),0);}
        assert_eq!(b.event(1,4,1,WINDOW),2);
        b.chain(false,7,1100);b.chain(false,7,1110);
        assert_eq!(b.rows[0].hits,1);
    }
    #[test]
    fn incident_identity_and_retention(){
        let mut b=Board::new();
        let id=b.event(3,2,17,1);
        assert!(!b.transition(id,2,1,2));
        assert!(!b.transition(id,1,0,2));
        assert!(b.transition(id,1,2,2));
        b.event(4,3,4,3);
        assert!(b.transition(id,2,2,4));
        assert!(b.transition(id,0,1,5));
        assert!(b.transition(id,1,1,6));
        assert!(b.transition(id,2,1,7));
        for i in 0..LIMIT-1 {b.event(6,i as u64,0,10);}
        assert_eq!(b.dropped,1);
        assert!(!b.transition(id,0,1,11));
        assert!(b.rows.iter().any(|r|r.id==2));
    }
    #[test]
    fn rate_ignores_duplicate_ticks_and_counter_reset(){
        let mut graph=Graph::new();
        graph.sample(0,5,1);graph.sample(0,99,4);graph.sample(18,185,91);
        assert_eq!(graph.points[35].rx,182);
        assert_eq!(graph.points[35].tx,91);
        graph.sample(36,1,1);
        assert_eq!(graph.points[35].rx,0);
    }
}

// Compare each ten-second bucket to the last four completed buckets.
// Count quiet periods too. Bound work even after a long idle interval.
#[derive(Clone,Copy)]
struct Activity {bucket:u64, count:u32, history:[u32;4], fired:bool}
impl Activity {
    const fn new()->Self{Self{bucket:0,count:0,history:[0;4],fired:false}}
    fn observe(&mut self,tick:u64,strict:bool)->bool {
        let now=tick/180;
        for _ in 0..now.saturating_sub(self.bucket).min(5) {
            self.history.rotate_left(1);
            self.history[3]=self.count;
            self.count=0;
            self.fired=false;
        }
        self.bucket=now;
        self.count=self.count.saturating_add(1);
        let sum:u64=self.history.iter().map(|&x|x as u64).sum();
        let (floor,multiple)=if strict {(5,2)}else{(8,3)};
        if now>=4 && !self.fired && self.count>=floor && 4*self.count as u64>sum*multiple {
            self.fired=true;
            return true;
        }
        false
    }
}

fn get(b:&[u8],i:usize)->u64 {u64::from_le_bytes(b[i..i+8].try_into().unwrap())}
fn put(b:&mut [u8],i:usize,n:u64){b[i..i+8].copy_from_slice(&n.to_le_bytes());}
impl Board {
    pub fn encode(&self,b:&mut [u8;1024]) {
        b.fill(0);
        for (i,n) in [self.boot,self.revision,self.serial,self.dropped,self.seen[0],self.seen[1]].iter().enumerate(){put(b,8*i,*n);}
        b[48]=self.strict as u8;
        b[49]=self.lockdown as u8;
        for (r,p) in self.rows.iter().zip(b[64..].chunks_exact_mut(80)) {
            for (i,n) in [r.id,r.boot,r.stamp,r.seq,r.first,r.last,r.hits,r.updated].iter().enumerate(){put(p,8*i,*n);}
            put(p,72,r.update_boot);
            p[64..68].copy_from_slice(&[r.rule as u8,r.tid,r.state as u8,r.owner as u8]);
        }
    }
    pub fn decode(b:&[u8;1024])->Option<Self>{
        let mut s=Self::new();
        let valid=|v:u64|v<u64::MAX/2;
        s.boot=get(b,0);s.revision=get(b,8);s.serial=get(b,16);s.dropped=get(b,24);
        s.seen=[get(b,32),get(b,40)];
        if !valid(s.boot)||s.boot==0||!valid(s.revision)||s.revision==0||s.serial>s.revision
            ||s.dropped>s.serial||s.seen.iter().any(|&n|n>s.revision)||b[48]>1||b[49]>1{return None;}
        s.strict=b[48]!=0;
        s.lockdown=b[49]!=0;
        let mut previous=s.serial+1;
        for (r,p) in s.rows.iter_mut().zip(b[64..].chunks_exact(80)) {
            if get(p,0)==0 {
                if p.iter().any(|&x|x!=0){return None;}
                previous=0;
                continue;
            }
            *r=Incident{update_boot:get(p,72),id:get(p,0),boot:get(p,8),stamp:get(p,16),seq:get(p,24),
                first:get(p,32),last:get(p,40),hits:get(p,48),updated:get(p,56),
                rule:p[64] as usize,tid:p[65],state:p[66] as usize,owner:p[67] as usize};
            if r.update_boot<r.boot||r.update_boot>s.boot||r.id>=previous||r.boot==0||r.boot>s.boot||r.stamp==0||r.stamp>s.revision||
                r.first>r.last||r.hits==0||r.rule>=RULES.len()||r.state>=STATES.len()||r.owner>=ROLES.len(){return None;}
            previous=r.id;
        }
        s.boot+=1;
        s.revision+=1;
        Some(s)
    }
}

#[test]
fn behavior_and_policy(){
    let mut b=Board::new();
    for i in 0..4 {for _ in 0..3 {b.observe(0,1,i*180);}}
    for _ in 0..9 {b.observe(0,2,721);}
    assert_eq!(b.rows[0].id,0);
    b.observe(0,3,722);
    assert_eq!(b.rows[0].rule,7);
    b.policy(true);
    for _ in 0..6 {b.observe(1,4,10000);}
    assert_eq!((b.rows[0].rule,b.rows[0].hits),(8,1));
    assert_eq!(b.event(0,5,1,10001),0);
    assert!(b.event(0,6,1,10002)>0);
}

#[test]
fn board_restart_does_not_merge_boot_sequences(){
    let mut b=Board::new();
    b.policy(true);
    b.event(4,3,2,50);
    let mut data=[0;1024];
    b.encode(&mut data);
    let mut next=Board::decode(&data).unwrap();
    assert!(next.strict);
    assert_eq!(next.event(4,3,2,10),2);
    assert_eq!(next.rows[1].boot,1);
    data[64+64]=255;
    assert!(Board::decode(&data).is_none());
}
