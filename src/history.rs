//! Console line recall. Keep only a whitelist of commands without operands.
//! No passwords, file contents, paths, endpoints or arguments enter this ring.
const KEEP:usize=12;
pub type Line=([u8;64],usize);
const EMPTY:Line=([0;64],0);
const WORDS:&[&[u8]]=&[
    b"dpm",b"soc",b"case",b"shield",b"store",b"help",b"help2",b"apps",b"run",b"desk",b"textdesk",b"ls",b"lsrom",b"cd",
    b"pwd",b"stat",b"mkdir",b"touch",b"append",b"cat",b"put",b"rm",b"rmdir",
    b"cp",b"mv",b"fs",b"fshelp",b"hex",b"dump",b"shared",b"home",b"log",
    b"whoami",b"login",b"logout",b"uptime",b"dhcp",b"reply",b"caps",b"mem",b"mem2",b"disk",
    b"ps",b"threads",b"wan",b"net",b"resolve",b"get",b"udp",b"clear",b"history",
];

pub struct History {
    rows:[Line;KEEP], used:usize, cursor:usize, draft:Line,
}

impl History {
    pub const fn new()->Self {
        Self {rows:[EMPTY;KEEP],used:0,cursor:0,draft:EMPTY}
    }

    pub fn submit(&mut self,line:Line) {
        self.cursor=0;
        self.draft=EMPTY;
        let word=&line.0[..line.1];
        if !WORDS.contains(&word) || matches!(word,b"login"|b"logout"|b"history"|b"clear")
            || self.rows[0]==line { return; }
        self.rows.rotate_right(1);
        self.rows[0]=line;
        self.used=(self.used+1).min(KEEP);
    }

    pub fn recall(&mut self, line:&mut Line, older:bool) {
        if older {
            if self.cursor==self.used { return; }
            if self.cursor==0 {self.draft=*line;}
            self.cursor+=1;
        } else if self.cursor>0 {self.cursor-=1;} else {return;}
        *line=if self.cursor==0 {self.draft} else {self.rows[self.cursor-1]};
    }

    pub fn recent(&self)->impl Iterator<Item=&[u8]> {
        self.rows[..self.used].iter().map(|(line,n)|&line[..*n])
    }
}

pub fn complete(line:&mut Line) {
    let prefix=&line.0[..line.1];
    if prefix.is_empty() {return;}
    let mut hits=WORDS.iter().copied().filter(|w|w.starts_with(prefix));
    let Some(first)=hits.next() else {return;};
    let len=hits.fold(first.len(),|len,w|len.min(first.iter().zip(w).take_while(|(a,b)|a==b).count()));
    line.0[..len].copy_from_slice(&first[..len]);
    line.1=len;
}

#[test]
fn recall_preserves_draft_and_excludes_payloads() {
    fn line(input:&[u8])->Line {
        let mut l=EMPTY;
        l.0[..input.len()].copy_from_slice(input);
        l.1=input.len();
        l
    }
    let mut h=History::new();
    h.submit(line(b"mem"));
    h.submit(line(b"put a private"));
    h.submit(line(b"login"));
    h.submit(line(b"ps"));
    let mut draft=line(b"thr");
    h.recall(&mut draft,true);
    assert_eq!(draft,line(b"ps"));
    h.recall(&mut draft,true);
    assert_eq!(draft,line(b"mem"));
    h.recall(&mut draft,false);
    h.recall(&mut draft,false);
    complete(&mut draft);
    assert_eq!(draft,line(b"threads"));
    assert_eq!(h.recent().count(),2);
}
