//! Compare paths, not inode slots or disk allocation details.
use crate::tree::{Tree, FILE, N};

pub const ADDED: usize = 0;
pub const CHANGED: usize = 1;
pub const REMOVED: usize = 2;

fn ancestors(t: &Tree, mut id: usize, stack: &mut [usize; N]) -> usize {
    let mut n = 0;
    while id != 0 && n < N {
        stack[n] = id;
        n += 1;
        id = t.nodes[id].parent as usize;
    }
    n
}

fn lookup(from: &Tree, id: usize, to: &Tree) -> Option<usize> {
    let mut stack = [0; N];
    let depth = ancestors(from, id, &mut stack);
    let mut here = 0;
    for &part in stack[..depth].iter().rev() {
        here = to.child(here, from.nodes[part].name())?;
    }
    Some(here)
}

pub fn path(t: &Tree, id: usize, buf: &mut [u8; N*25]) -> usize {
    let mut stack = [0; N];
    let depth = ancestors(t, id, &mut stack);
    let mut n = 0;
    for &part in stack[..depth].iter().rev() {
        let name = t.nodes[part].name();
        buf[n] = b'/';
        n += 1;
        buf[n..n+name.len()].copy_from_slice(name);
        n += name.len();
    }
    n
}

pub fn compare(before: &Tree, after: &Tree, mut emit: impl FnMut(usize, &Tree, usize)) {
    for (id, node) in after.nodes.iter().enumerate().skip(1) {
        if node.kind == 0 { continue; }
        if let Some(old) = lookup(after, id, before) {
            let prior = &before.nodes[old];
            if node.kind != prior.kind || (node.kind == FILE &&
                    (node.size != prior.size || node.digest != prior.digest)) {
                emit(CHANGED, after, id);
            }
        } else {
            emit(ADDED, after, id);
        }
    }
    for (id, node) in before.nodes.iter().enumerate().skip(1) {
        if node.kind != 0 && lookup(before, id, after).is_none() {
            emit(REMOVED, before, id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::{Node, DIR};
    #[test]
    fn reused_slots_and_nested_paths() {
        let mut old = Tree::new();
        old.nodes[1] = Node::named(0,b"docs",DIR).unwrap();
        old.nodes[2] = Node::named(1,b"a",FILE).unwrap();
        old.nodes[3] = Node::named(0,b"a",FILE).unwrap();
        let mut now = Tree::new();
        now.nodes[1] = old.nodes[3];
        now.nodes[1].bank = 1;
        now.nodes[4] = old.nodes[1];
        now.nodes[5] = Node::named(4,b"a",FILE).unwrap();
        compare(&old,&now,|_,_,_| panic!("physical layout changed only"));
        now.nodes[5].digest[31] = 1;
        now.nodes[1] = Node::named(0,b"b",FILE).unwrap();
        let mut result = Vec::new();
        compare(&old,&now,|kind,t,id|{
            let mut buf = [0; N*25];
            let n = path(t,id,&mut buf);
            result.push((kind,buf[..n].to_vec()));
        });
        assert_eq!(result, vec![(ADDED,b"/b".to_vec()),(CHANGED,b"/docs/a".to_vec()),
                               (REMOVED,b"/a".to_vec())]);
    }
    #[test]
    fn deep_rename_and_kind_change() {
        let mut old = Tree::new();
        let mut now = Tree::new();
        for i in 1..N {
            old.nodes[i] = Node::named(i-1,&[b'x';24],DIR).unwrap();
            now.nodes[i] = old.nodes[i];
        }
        let mut buf = [0; N*25];
        assert_eq!(path(&old,N-1,&mut buf),(N-1)*25);
        now.nodes[1] = Node::named(0,&[b'x';24],FILE).unwrap();
        now.nodes[2..].fill(Node::EMPTY);
        let mut count = [0;3];
        compare(&old,&now,|k,_,_|count[k]+=1);
        assert_eq!(count,[0,1,N-2]);
    }
}
