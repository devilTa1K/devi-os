//! Bounded rules over recorded guest events. Runs under the audit lock.
//! No allocation, disk access, UI calls or additional locks on this path.
pub const LIMIT:usize=12;
pub const RULES:[&str;7]=["Login failures","Denied burst","Network failures",
    "Invalid pointer","Protection fault","Audit chain broken","Manual review"];
pub const STATES:[&str;3]=["Open","Assigned","Resolved"];
pub const ROLES:[&str;3]=["System","Operator","Analyst"];
const WINDOW:u64=18*60;

#[derive(Clone,Copy)]
pub struct Incident {
    pub id:u64, pub rule:usize, pub seq:u64, pub tid:u8, pub hits:u64,
    pub first:u64, pub last:u64, pub state:usize, pub owner:usize, pub updated:u64,
}
const EMPTY:Incident=Incident{id:0,rule:0,seq:0,tid:0,hits:0,first:0,last:0,state:0,owner:0,updated:0};

pub struct Board {
    pub rows:[Incident;LIMIT],
    pub dropped:u64,
    serial:u64,
    bursts:[[u64;5];3],
    used:[usize;3],
    broken:bool,
}

impl Board {
    pub const fn new()->Self{
        Self{rows:[EMPTY;LIMIT],dropped:0,serial:0,bursts:[[0;5];3],used:[0;3],broken:false}
    }

    pub fn event(&mut self,rule:usize,seq:u64,tid:u8,tick:u64)->u64 {
        let mut hits=1;
        let mut first=tick;
        if rule<3 {
            let n=[3,5,3][rule];
            let times=&mut self.bursts[rule][..n];
            times.rotate_left(1);
            times[n-1]=tick;
            self.used[rule]=(self.used[rule]+1).min(n);
            if self.used[rule]<n || tick.saturating_sub(times[0])>WINDOW {return 0;}
            hits=n as u64;
            first=times[0];
        }
        // Track the most recent triggering event. Never reopen a resolved
        // record implicitly. Manual cases always have their own identity.
        if rule!=6 {
            if let Some(row)=self.rows.iter_mut().find(|r|r.id!=0 && r.rule==rule
                && r.state!=2 && tick.saturating_sub(r.last)<=WINDOW && (rule<3 || r.tid==tid)) {
                row.last=tick;row.seq=seq;row.tid=tid;row.hits=row.hits.saturating_add(1);
                return row.id;
            }
        }
        let slot=self.rows.iter().rposition(|r|r.id==0 || r.state==2).unwrap_or(LIMIT-1);
        if self.rows[slot].id!=0 {self.dropped+=1;}
        self.rows[..=slot].rotate_right(1);
        self.serial+=1;
        self.rows[0]=Incident{id:self.serial,rule,seq,tid,first,last:tick,hits,updated:tick,..EMPTY};
        self.serial
    }

    pub fn chain(&mut self,ok:bool,seq:u64,tick:u64){
        if !ok && !self.broken {self.event(5,seq,0,tick);}
        self.broken=!ok;
    }

    pub fn transition(&mut self,id:u64,state:usize,role:usize,tick:u64)->bool {
        if id==0 || state>=STATES.len() || !(1..ROLES.len()).contains(&role){return false;}
        let Some(r)=self.rows.iter_mut().find(|r|r.id==id) else {return false;};
        if !matches!((r.state,state),(0,1)|(1,2)|(2,0)){return false;}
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
