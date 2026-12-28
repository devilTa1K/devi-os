//! Secondary IDE master. Publish a generation only after its payload and
//! inode table have been flushed and read back. Never overwrite live data.
use crate::tree::{Node, N, FILE};
use crate::files::Store;
use sha2::{Digest, Sha256};

type Sector = [u8; 512];

fn read(lba: usize) -> Option<Sector> {
    let mut block = [0; 512];
    crate::disk::pio(true, lba, &mut block, false)?;
    Some(block)
}

fn write(lba: usize, mut block: Sector) -> Option<()> {
    crate::disk::pio(true, lba, &mut block, true)?;
    (read(lba)? == block).then_some(())
}

fn extent(id: usize, node: Node) -> usize {
    19 + ((id - 1) * 2 + node.bank as usize) * 16
}

fn load(s: &mut Store, bank: usize, header: &Sector) -> Option<u64> {
    let gen = u64::from_le_bytes(header[8..16].try_into().ok()?);
    if &header[..8] != b"DTFS0001" || gen == 0 || gen as usize % 2 != bank
        || Sha256::digest(&header[..480])[..] != header[480..] { return None; }
    let mut hash = Sha256::new();
    for i in 0..8 {
        let block = read(3 + bank * 8 + i)?;
        hash.update(block);
        for (j, row) in block.chunks_exact(64).enumerate() {
            s.tree.nodes[8*i+j] = Node::decode(row)?;
        }
    }
    if hash.finalize()[..] != header[16..48] || !s.tree.valid() { return None; }
    for id in 1..N {
        let node = s.tree.nodes[id];
        if node.kind != FILE { continue; }
        let data = &mut s.data[id][..node.size as usize];
        for (i, chunk) in data.chunks_mut(512).enumerate() {
            chunk.copy_from_slice(&read(extent(id, node)+i)?[..chunk.len()]);
        }
        if Sha256::digest(data)[..] != node.digest { return None; }
    }
    Some(gen)
}

pub fn mount(s: &mut Store) -> Option<u64> {
    let tag = read(0)?;
    if &tag[..16] != b"DT-FILES-V1-QEMU" || tag[16..].iter().any(|&b| b != 0) { return None; }
    let h = [read(1)?, read(2)?];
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
            write(extent(id, node)+i, block)?;
        }
    }
    let mut hash = Sha256::new();
    for (i, group) in s.tree.nodes.chunks_exact(8).enumerate() {
        let mut block = [0; 512];
        for (node, row) in group.iter().zip(block.chunks_exact_mut(64)) { node.encode(row); }
        hash.update(block);
        write(3 + bank * 8 + i, block)?;
    }
    let mut h = [0; 512];
    h[..8].copy_from_slice(b"DTFS0001");
    h[8..16].copy_from_slice(&generation.to_le_bytes());
    h[16..48].copy_from_slice(&hash.finalize());
    let sum = Sha256::digest(&h[..480]);
    h[480..].copy_from_slice(&sum);
    write(1 + bank, h)
}
