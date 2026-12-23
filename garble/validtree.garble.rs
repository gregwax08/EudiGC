// Check 4 with a Merkle tree over the valid credentials (thesis 6.4.4): the wallet proves that its leaf is still in the
// tree of the scheduled version.
// Every credential has a fixed leaf position, its leaf holds the hash of its revocation handle. Revoking overwrites the
// leaf with a public constant, so a revoked credential has no path to the root any more. Party 0 (relying party)
// inputs the scheduled revocation root (a public value; its signature would be checked outside the circuit, not
// simulated here); the wallet
// inputs the position of its leaf and its path. The handle comes from the credential (the shared values).
// py/block_validtree.py replaces DEPTH.

// The leaf: SHA-256 of the 4 bytes of the handle (one compression with the padding, the same as hashlib.sha256)
fn validtree_leaf(handle: u32) -> [u32; 8] {
    // the SHA-256 initial hash value H(0), FIPS 180-4 section 5.3.3 (IV in py/sha256.py)
    let iv = [1779033703u32, 3144134277u32, 1013904242u32, 2773480762u32,
              1359893119u32, 2600822924u32, 528734635u32, 1541459225u32];
    // the padded block: the handle, a single 1 bit (0x80000000), zeros, and the length in bits (4 * 8)
    let mut block = [0u32; 16];
    block[0] = handle;
    block[1] = 2147483648u32;
    block[15] = 32u32;
    sha256_compress(iv, block)
}

fn check_validtree(handle: u32, revocation_root: [u32; 8], own: (u32, [[u32; 8]; DEPTH])) -> bool {
    let (leaf_index, path) = own;
    // the circuit computes the leaf as the hash of the handle; the position may be a free input of the wallet: placing
    // the handle at another position would need a collision of SHA-256
    let mut node = validtree_leaf(handle);
    let mut index = leaf_index;
    for sibling in path {
        let (left, right) = tree_swap(node, sibling, index);
        node = node_hash(left, right);
        index = index >> 1u8;
    }
    node == revocation_root
}
