//! Categories use the existing DT1 event numbers. No text or paths in records.
pub const CATEGORIES:[&str;6]=["all","alerts","auth","process","network","storage"];
pub fn matches(group:usize,kind:u8,arg:u64)->bool {
    match group {
        0=>true,
        1=>matches!((kind,arg),(3|4|8|10,_)|(19,3)|(21,5)),
        2=>matches!(kind,5|6|8|19),
        3=>matches!(kind,2|4|7|10|11|12|13),
        4=>kind==21,
        5=>kind==20 || (kind==19 && (arg==12 || (101..=208).contains(&arg))),
        _=>false,
    }
}
#[derive(Clone,Copy,Default)]
pub struct Query {pub group:usize,pub tid:Option<u8>,pub skip:usize,pub since:u64}
impl Query {
    pub fn parse(text:&str)->Option<Self>{
        let mut args=text.split_ascii_whitespace();
        let name=args.next().unwrap_or("all");
        let group=CATEGORIES.iter().position(|&s|s==name)?;
        let tid=match args.next(){None|Some("all")=>None,Some(s)=>Some(s.parse().ok()?)};
        let skip=args.next().unwrap_or("0").parse().ok()?;
        let since=args.next().unwrap_or("0").parse().ok()?;
        if args.next().is_some() || skip>=64 {return None;}
        Some(Self{group,tid,skip,since})
    }
    pub fn accepts(&self,kind:u8,arg:u64,tid:u8,tick:u64)->bool{
        tick>=self.since && self.tid.map_or(true,|id|id==tid) && matches(self.group,kind,arg)
    }
}

#[test]
fn category_thread_time_and_bounds(){
    let q=Query::parse("alerts 7 3 120").unwrap();
    assert!(q.accepts(21,5,7,120));
    assert!(!q.accepts(21,5,8,120));
    assert!(!q.accepts(21,5,7,119));
    assert!(!q.accepts(21,2,7,122));
    assert!(matches(5,19,102));
    assert!(matches(5,19,12));
    for bad in ["unknown","alerts 256","all all 64","all 1 0 0 1"] {assert!(Query::parse(bad).is_none());}
}