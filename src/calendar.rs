// QEMU PC CMOS year is relative to 2000. Read stable samples in rtc().
#[derive(Clone,Copy,Debug,PartialEq)]
pub struct Date {pub year:u32,pub month:u32,pub day:u32,pub hour:u32,pub minute:u32}
pub fn days(year:u32,month:u32)->u32 {
    match month {
        2 if year%4==0 && (year%100!=0 || year%400==0)=>29,
        2=>28, 4|6|9|11=>30, 1..=12=>31, _=>0,
    }
}
impl Date {
    pub fn decode(raw:[u8;6])->Option<Self> {
        let mode=raw[5];
        let decode=|v:u8|->Option<u32>{
            if mode&4!=0 {Some(v as u32)}
            else if v&15>9 || v>>4>9 {None}
            else {Some((v as u32>>4)*10+(v&15) as u32)}
        };
        let mut hour=decode(raw[1]&127)?;
        if mode&2==0 {
            if !(1..=12).contains(&hour){return None;}
            hour=hour%12+if raw[1]&128!=0{12}else{0};
        }
        let d=Self{minute:decode(raw[0])?,hour,day:decode(raw[2])?,month:decode(raw[3])?,year:2000+decode(raw[4])?};
        (d.minute<60 && hour<24 && d.year<=2099 && d.day>0 && d.day<=days(d.year,d.month)).then_some(d)
    }
    pub fn first_monday_index(self)->u32 {
        let mut n=5; // 1 Jan 2000 was Saturday.
        for y in 2000..self.year {n+=337+days(y,2);}
        for m in 1..self.month {n+=days(self.year,m);}
        n%7
    }
    pub fn clock(self)->[u8;5] {
        [48+(self.hour/10) as u8,48+(self.hour%10) as u8,58,48+(self.minute/10) as u8,48+(self.minute%10) as u8]
    }
}

#[cfg(not(test))]
pub fn rtc()->Option<Date> {rtc_seconds().map(|t|t.0)}

#[cfg(not(test))]
pub fn rtc_seconds()->Option<(Date,u32)> {
    use x86_64::instructions::{interrupts,port::Port};
    interrupts::without_interrupts(|| {
        // SAFETY: PC CMOS index/data pair, NMI left enabled. No IRQ handler uses CMOS.
        let read=|r:u8| unsafe {Port::<u8>::new(0x70).write(r);Port::<u8>::new(0x71).read()};
        let sample=||([read(2),read(4),read(7),read(8),read(9),read(11)],read(0));
        if read(10)&128!=0 {return None;}
        let a=sample();
        if a!=sample() || read(10)&128!=0 {return None;}
        let sec=if a.0[5]&4!=0 {a.1}else{(a.1>>4)*10+(a.1&15)};
        if sec>=60{return None;}
        Some((Date::decode(a.0)?,sec as u32))
    })
}

#[test]
fn rtc_formats_and_weekdays(){
    let d=Date::decode([0x59,0x91,0x29,2,0x24,0]).unwrap();
    assert_eq!(d.clock(),*b"23:59");
    assert_eq!(d.first_monday_index(),3);
    assert!(Date::decode([0,0,29,2,25,6]).is_none());
    assert_eq!(Date::decode([1,0,1,1,27,6]).unwrap().first_monday_index(),4);
}
