//! Shared volume on secondary master and two private volumes on secondary slave. Publish a generation only after its payload and
//! inode table have been flushed and read back. Never overwrite live data.
use crate::tree::{Node, N, FILE};
use crate::files::Store;
use sha2::{Digest, Sha256};

type Sector = [u8; 512];

fn read(target: u8, lba: usize) -> Option<Sector> {
    let mut block = [0; 512];
    crate::disk::pio(target, lba, &mut block, false)?;
    Some(block)
}

fn write(target: u8, lba: usize, mut block: Sector) -> Option<()> {
    crate::disk::pio(target, lba, &mut block, true)?;
    (read(target, lba)? == block).then_some(())
}

fn extent(id: usize, node: Node) -> usize {
    if node.start!=0 {node.start as usize}
    else {19 + ((id - 1) * 2 + node.bank as usize) * 16}
}

fn metadata(target: u8, dynamic: bool, tree: &mut crate::tree::Tree,
            bank: usize, header: &Sector) -> Option<u64> {
    let gen = u64::from_le_bytes(header[8..16].try_into().ok()?);
    let magic=if dynamic {b"DTFS0002"} else {b"DTFS0001"};
    if &header[..8] != magic || gen == 0 || gen as usize % 2 != bank
        || Sha256::digest(&header[..480])[..] != header[480..] { return None; }
    let mut hash = Sha256::new();
    for i in 0..8 {
        let block = read(target, 3 + bank * 8 + i)?;
        hash.update(block);
        for (j, row) in block.chunks_exact(64).enumerate() {
            tree.nodes[8*i+j] = Node::decode(row)?;
        }
    }
    if hash.finalize()[..] != header[16..48] || !tree.valid() || !tree.layout_ok(dynamic) { return None; }
    Some(gen)
}

fn load(s: &mut Store, bank: usize, header: &Sector) -> Option<u64> {
    let gen = metadata(s.target, s.dynamic, &mut s.tree, bank, header)?;
    for id in 1..N {
        let node = s.tree.nodes[id];
        if node.kind != FILE { continue; }
        let data = &mut s.data[id][..node.size as usize];
        for (i, chunk) in data.chunks_mut(512).enumerate() {
            chunk.copy_from_slice(&read(s.target, extent(id, node)+i)?[..chunk.len()]);
        }
        if Sha256::digest(data)[..] != node.digest { return None; }
    }
    Some(gen)
}

// One unlink per commit. Retain only a path whose prior inode is now vacant.
pub fn removed(s: &Store, current: u64) -> crate::tree::Result<alloc::string::String> {
    use crate::tree::Tree;
    static PREVIOUS: spin::Mutex<Tree> = spin::Mutex::new(Tree::new());
    if s.target != 1 || current < 2 { return Err(b"No previous shared commit"); }
    let bank = ((current-1)%2) as usize;
    let mut old = PREVIOUS.lock();
    let header = read(1,1+bank).ok_or(&b"History read error"[..])?;
    if metadata(1,s.dynamic,&mut old,bank,&header) != Some(current-1) {
        return Err(b"History unavailable");
    }
    for id in 1..N {
        if old.nodes[id].kind == FILE && s.tree.nodes[id].kind == 0 {
            let mut path = [0;N*25];
            let n = crate::changes::path(&old,id,&mut path);
            if s.tree.resolve(&path[..n]).is_err() {
                return Ok(alloc::string::String::from(core::str::from_utf8(&path[..n]).unwrap()));
            }
        }
    }
    Err(b"No file removed in the last shared commit")
}

// Only read the shared device. Keep the historical table off the kernel stack.
pub fn deleted(s: &Store, current: u64, path: &[u8], dst: &mut [u8]) -> crate::tree::Result<usize> {
    use crate::tree::Tree;
    static HISTORY: spin::Mutex<Tree> = spin::Mutex::new(Tree::new());
    if s.target != 1 || current < 2 { return Err(b"No previous commit"); }
    if s.tree.resolve(path).is_ok() { return Err(b"Path still exists"); }
    let bank = ((current - 1) % 2) as usize;
    let mut old = HISTORY.lock();
    let header = read(1, 1 + bank).ok_or(&b"History read error"[..])?;
    if metadata(1, s.dynamic, &mut old, bank, &header) != Some(current - 1) {
        return Err(b"History unavailable");
    }
    let id = old.resolve(path)?;
    let node = old.nodes[id];
    if node.kind != FILE || s.tree.nodes[id].kind != 0 { return Err(b"Not a deleted file"); }
    let size = node.size as usize;
    if size > dst.len() { return Err(b"Use offline recovery"); }
    for (i, chunk) in dst[..size].chunks_mut(512).enumerate() {
        let block = read(1, extent(id, node) + i).ok_or(&b"History read error"[..])?;
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
    if Sha256::digest(&dst[..size])[..] != node.digest { return Err(b"History digest mismatch"); }
    Ok(size)
}

pub fn mount(s: &mut Store) -> Option<u64> {
    let tag = read(s.target, 0)?;
    s.dynamic=s.target==1 && &tag[..16]==b"DT-FILES-V2-QEMU";
    let expected = match s.target {
        1 if s.dynamic => b"DT-FILES-V2-QEMU",
        1 => b"DT-FILES-V1-QEMU",
        2 => b"DT-ADMIN-V1-QEMU",
        3 => b"DT-STAFF-V1-QEMU",
        _ => return None,
    };
    if &tag[..16] != expected || tag[16..].iter().any(|&b| b != 0) { return None; }
    let h = [read(s.target, 1)?, read(s.target, 2)?];
    if h == [[0; 512]; 2] { return Some(0); }
    let generation = |i: usize| u64::from_le_bytes(h[i][8..16].try_into().unwrap());
    let b = usize::from(generation(1) > generation(0));
    load(s, b, &h[b]).or_else(|| load(s, b^1, &h[b^1]))
}

pub fn commit(s: &Store, generation: u64, changed: Option<usize>) -> Option<()> {
    let bank = generation as usize % 2;
    if let Some(id) = changed {
        let node = s.tree.nodes[id];
        for (i, chunk) in s.stage[..node.size as usize].chunks(512).enumerate() {
            let mut block = [0; 512];
            block[..chunk.len()].copy_from_slice(chunk);
            write(s.target, extent(id, node)+i, block)?;
        }
    }
    let mut hash = Sha256::new();
    for (i, group) in s.tree.nodes.chunks_exact(8).enumerate() {
        let mut block = [0; 512];
        for (node, row) in group.iter().zip(block.chunks_exact_mut(64)) { node.encode(row); }
        hash.update(block);
        write(s.target, 3 + bank * 8 + i, block)?;
    }
    let mut h = [0; 512];
    h[..8].copy_from_slice(if s.dynamic {b"DTFS0002"} else {b"DTFS0001"});
    h[8..16].copy_from_slice(&generation.to_le_bytes());
    h[16..48].copy_from_slice(&hash.finalize());
    let sum = Sha256::digest(&h[..480]);
    h[480..].copy_from_slice(&sum);
    write(s.target, 1 + bank, h)
}
