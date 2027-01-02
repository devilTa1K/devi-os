//! Flat inode table with hierarchical paths. Index 0 is the implicit root.
//! Paths are resolved component by component. No symlinks or hidden aliases.
pub const N: usize = 64;
pub const LEGACY:usize=8192;
pub const MAX:usize=32768;
const FIRST:usize=19;
const END:usize=2048;
pub const FILE: u8 = 1;
pub const DIR: u8 = 2;
pub type Result<T> = core::result::Result<T, &'static [u8]>;

#[derive(Clone, Copy)]
pub struct Node {
    pub kind: u8,
    pub parent: u8,
    pub bank: u8,
    pub size: u16,
    pub start:u16,
    pub digest: [u8; 32],
    len: u8,
    name: [u8; 24],
}

impl Node {
    pub const EMPTY: Self = Self {
        kind: 0, parent: 0, bank: 0, size: 0, start:0, digest: [0; 32], len: 0, name: [0; 24],
    };

    pub fn name(&self) -> &[u8] { &self.name[..self.len as usize] }

    pub fn named(parent: usize, name: &[u8], kind: u8) -> Result<Self> {
        if name.is_empty() || name.len() > 24 || matches!(name, b"." | b"..")
            || !name.iter().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(c)) {
            return Err(b"invalid name (1-24 bytes)");
        }
        let mut n = Self::EMPTY;
        n.parent = parent as u8;
        n.kind = kind;
        n.len = name.len() as u8;
        n.name[..name.len()].copy_from_slice(name);
        Ok(n)
    }

    pub fn encode(&self, row: &mut [u8]) {
        row.fill(0);
        row[..4].copy_from_slice(&[self.kind, self.parent, self.bank, self.len]);
        row[4..6].copy_from_slice(&self.size.to_le_bytes());
        row[6..8].copy_from_slice(&self.start.to_le_bytes());
        row[8..32].copy_from_slice(&self.name);
        row[32..64].copy_from_slice(&self.digest);
    }

    pub fn decode(row: &[u8]) -> Option<Self> {
        if row.len() != 64 { return None; }
        if row.iter().all(|&b| b == 0) { return Some(Self::EMPTY); }
        let len = row[3] as usize;
        let size = u16::from_le_bytes([row[4], row[5]]);
        if len > 24 || row[1] as usize >= N || row[2] > 1 || size as usize > MAX
            || !matches!(row[0], FILE | DIR)
            || row[8+len..32].iter().any(|&b| b != 0) { return None; }
        let mut n = Self::named(row[1] as usize, &row[8..8+len], row[0]).ok()?;
        n.size = size;
        n.start=u16::from_le_bytes([row[6],row[7]]);
        n.bank = row[2];
        n.digest.copy_from_slice(&row[32..64]);
        if n.kind == DIR && (n.start!=0 || size != 0 || n.bank != 0 || n.digest != [0; 32]) { return None; }
        Some(n)
    }
}

pub struct Tree {
    pub nodes: [Node; N],
    pub cwd: usize,
}

impl Tree {
    pub const fn new() -> Self { Self { nodes: [Node::EMPTY; N], cwd: 0 } }

    pub fn directory(&self, id: usize) -> bool { id == 0 || self.nodes[id].kind == DIR }

    pub fn child(&self, dir: usize, name: &[u8]) -> Option<usize> {
        self.nodes.iter().position(|n| n.kind != 0 && n.parent as usize == dir && n.name() == name)
    }

    pub fn resolve(&self, path: &[u8]) -> Result<usize> {
        let mut id = if path.starts_with(b"/") { 0 } else { self.cwd };
        for part in path.split(|&c| c == b'/').filter(|p| !p.is_empty()) {
            if !self.directory(id) { return Err(b"not a directory"); }
            id = match part {
                b"." => id,
                b".." => self.nodes[id].parent as usize,
                _ => self.child(id, part).ok_or(&b"path not found"[..])?,
            };
        }
        if path.ends_with(b"/") && !self.directory(id) { return Err(b"not a directory"); }
        Ok(id)
    }

    pub fn destination(&self, path: &[u8], kind: u8) -> Result<Node> {
        let (parent, name) = match path.iter().rposition(|&b| b == b'/') {
            Some(i) => (self.resolve(&path[..=i])?, &path[i+1..]),
            None => (self.cwd, path),
        };
        Node::named(parent, name, kind)
    }

    pub fn vacant(&self) -> Result<usize> {
        (1..N).find(|&i| self.nodes[i].kind == 0).ok_or(b"volume full")
    }

    pub fn under(&self, mut id: usize, ancestor: usize) -> bool {
        for _ in 0..N {
            if id == ancestor { return true; }
            if id == 0 { return false; }
            id = self.nodes[id].parent as usize;
        }
        true // reject cycles
    }

    pub fn valid(&self) -> bool {
        if self.nodes[0].kind != 0 { return false; }
        for (id, n) in self.nodes.iter().enumerate().skip(1) {
            if n.kind == 0 { continue; }
            let p = n.parent as usize;
            if p >= N || !self.directory(p) || self.under(p, id)
                || self.child(p, n.name()) != Some(id) { return false; }
        }
        true
    }

    // V2 uses one contiguous extent per non-empty file. Keep the current
    // generation allocated until the replacement header is durable.
    fn occupation(&self)->Option<[bool;END]> {
        let mut used=[false;END];
        for n in &self.nodes {
            let first=n.start as usize;
            if n.size==0 {
                if first!=0 {return None;}
                continue;
            }
            let end=first+(n.size as usize).div_ceil(512);
            if first<FIRST || end>END || used[first..end].contains(&true) {return None;}
            used[first..end].fill(true);
        }
        Some(used)
    }

    #[cfg(any(test, feature="notes-disk"))]
    pub fn layout_ok(&self,dynamic:bool)->bool {
        if dynamic {self.occupation().is_some()}
        else {self.nodes.iter().all(|n| n.start==0 && n.size as usize<=LEGACY)}
    }

    pub fn allocate(&self,len:usize)->Result<u16> {
        if len==0 {return Ok(0);}
        if len>MAX {return Err(b"file too large");}
        let used=self.occupation().ok_or(&b"invalid extent map"[..])?;
        let count=len.div_ceil(512);
        let mut run=0;
        for (i,&busy) in used.iter().enumerate().skip(FIRST) {
            run=if busy {0} else {run+1};
            if run==count {return Ok((i+1-count) as u16);}
        }
        Err(b"no contiguous space")
    }

    pub fn removable(&self, id: usize) -> Result<()> {
        if id == 0 || self.under(self.cwd, id) { return Err(b"directory in use"); }
        if self.nodes.iter().any(|n| n.kind != 0 && n.parent as usize == id) {
            return Err(b"directory not empty");
        }
        Ok(())
    }
}

#[test]
fn paths_and_invariants() {
    let mut t = Tree::new();
    t.nodes[1] = t.destination(b"/work", DIR).unwrap();
    t.nodes[2] = t.destination(b"work/file", FILE).unwrap();
    t.cwd = 1;
    assert_eq!(t.resolve(b"../work/./file"), Ok(2));
    assert_eq!(t.resolve(b"/../../"), Ok(0));
    assert!(t.resolve(b"file/..").is_err());
    assert!(t.removable(1).is_err());
    assert!(t.destination(b"../.", FILE).is_err());
    assert!(t.destination(b"/a b", FILE).is_err());
    assert!(t.valid());
    t.nodes[3] = t.nodes[2];
    assert!(!t.valid());
    t.nodes[3] = Node::EMPTY;
    t.nodes[1].parent = 1;
    assert!(!t.valid());
}

#[test]
fn metadata_limits() {
    let mut row = [0; 64];
    let mut n = Node::named(3,b"photo.bin",FILE).unwrap();
    n.size = MAX as u16;
    n.encode(&mut row);
    assert_eq!(Node::decode(&row).unwrap().name(), b"photo.bin");
    for (pos, value) in [(0,3),(1,64),(2,2),(3,25),(5,129),(8,47)] {
        let mut broken = row;
        broken[pos] = value;
        assert!(Node::decode(&broken).is_none());
    }
    let mut t = Tree::new();
    for i in 1..N { t.nodes[i] = n; }
    assert!(t.vacant().is_err());
}

#[test]
fn extents_are_disjoint_and_bounds_checked() {
    let mut t=Tree::new();
    let mut n=Node::named(0,b"a",FILE).unwrap();
    n.size=513;
    n.start=t.allocate(513).unwrap();
    assert_eq!(n.start,19);
    t.nodes[1]=n;
    assert_eq!(t.allocate(1),Ok(21));
    assert!(t.layout_ok(true));
    assert!(!t.layout_ok(false));
    t.nodes[2]=n;
    assert!(!t.layout_ok(true));
    t.nodes[2].start=2047;
    assert!(!t.layout_ok(true));
    t.nodes[2].start=2046;
    assert!(t.layout_ok(true));
    t.nodes[1]=Node::EMPTY;
    assert_eq!(t.allocate(MAX),Ok(19));
    for i in 1..=31 {
        t.nodes[i]=n;
        t.nodes[i].size=MAX as u16;
        t.nodes[i].start=(19+(i-1)*64) as u16;
    }
    assert!(t.allocate(MAX).is_err());
}
