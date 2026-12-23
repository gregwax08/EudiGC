// The parts every Merkle tree of this project shares (batch issuance and the three revocation trees).

// The parent of two nodes: one SHA-256 compression of left || right (64 bytes, no padding), one hash per level.
// The depth of every tree is fixed in the circuit, so an inner node can't be presented as a leaf (thesis 5.2.3).
fn node_hash(left: [u32; 8], right: [u32; 8]) -> [u32; 8] {
    // the SHA-256 initial hash value H(0), FIPS 180-4 section 5.3.3 (IV in py/sha256.py)
    let iv = [1779033703u32, 3144134277u32, 1013904242u32, 2773480762u32,
              1359893119u32, 2600822924u32, 528734635u32, 1541459225u32];
    let mut block = [0u32; 16];
    for i in 0usize..8usize {
        block[i] = left[i];
        block[i + 8usize] = right[i];
    }
    sha256_compress(iv, block)
}

// Puts node and sibling into the right order for node_hash: the lowest bit of pos is 0 if node is the left child,
// 1 if it is the right child. A swap with an if would cost 2 AND gates per bit of both hashes (1,024 per level);
// here the swap is an XOR mask: d = (node ^ sibling) & mask is the
// difference where the two are swapped, 1 AND gate per bit (256 per level), like the switching
// blocks of Kolesnikov, Schneider (ICALP 2008). The mask itself is free: an if on a
// secret bit that only picks one of two constants.
fn tree_swap(node: [u32; 8], sibling: [u32; 8], pos: u32) -> ([u32; 8], [u32; 8]) {
    let mask = if (pos & 1u32) == 1u32 { 4294967295u32 } else { 0u32 };
    let mut left = node;
    let mut right = sibling;
    for i in 0usize..8usize {
        let d = (node[i] ^ sibling[i]) & mask;
        left[i] = node[i] ^ d;
        right[i] = sibling[i] ^ d;
    }
    (left, right)
}
