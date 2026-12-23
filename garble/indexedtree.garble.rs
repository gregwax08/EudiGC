// Check 4 with an indexed Merkle tree (thesis 6.4.6): the tree holds only the revoked handles, in sorted order. Every
// leaf stores a revoked handle v together with the next larger revoked handle, next; the last leaf's next is
// 2^32 - 1 (never a handle). To prove that its handle x is not revoked, the wallet shows the leaf (v, next) with
// v < x < next, the low leaf, together with its position and its path. Party 0 (relying party) inputs the scheduled
// revocation root (a public value); the handle comes from the credential (the shared values). The position can be a
// free input: in a correctly sorted list only one leaf encloses x.
// py/block_indexedtree.py replaces DEPTH.

// The leaf: SHA-256 of its 8 bytes (v, next) (one compression with the padding, the same as hashlib.sha256)
fn indexedtree_leaf(value: u32, next: u32) -> [u32; 8] {
    // the SHA-256 initial hash value H(0), FIPS 180-4 section 5.3.3 (IV in py/sha256.py)
    let iv = [1779033703u32, 3144134277u32, 1013904242u32, 2773480762u32,
              1359893119u32, 2600822924u32, 528734635u32, 1541459225u32];
    // the padded block: v, next, a single 1 bit (0x80000000), zeros, and the length in bits (8 * 8)
    let mut block = [0u32; 16];
    block[0] = value;
    block[1] = next;
    block[2] = 2147483648u32;
    block[15] = 64u32;
    sha256_compress(iv, block)
}

fn check_indexedtree(handle: u32, revocation_root: [u32; 8], own: ((u32, u32), u32, [[u32; 8]; DEPTH])) -> bool {
    let (low_leaf, leaf_index, path) = own;
    let (value, next) = low_leaf;
    // 1. the handle lies strictly between the two values of the low leaf. A revoked handle has no such leaf: the leaf
    //    below it has next == x, its own leaf has v == x
    let in_gap = (value < handle) & (handle < next);
    // 2. the low leaf is in the tree: the circuit computes the leaf from its two values and hashes up its path
    let mut node = indexedtree_leaf(value, next);
    let mut index = leaf_index;
    for sibling in path {
        let (left, right) = tree_swap(node, sibling, index);
        node = node_hash(left, right);
        index = index >> 1u8;
    }
    in_gap & (node == revocation_root)
}
