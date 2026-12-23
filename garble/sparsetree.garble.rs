// Check 4 with a sparse Merkle tree (thesis 6.4.5): one leaf for every possible revocation handle; the leaves of revoked
// handles are marked, all others hold the empty value (8 zero words). The wallet proves that the leaf at its handle is
// still empty. Party 0 (relying party) inputs the scheduled revocation root (a public value); the wallet inputs only
// the path. The position is not a free input: the direction bits of the path are the bits of the handle from the
// credential, and the circuit starts from the empty value (a constant), so a wallet whose leaf is marked can't pass.
// The depth is the bit length of the handle.
// py/block_sparsetree.py replaces DEPTH.

fn check_sparsetree(handle: u32, revocation_root: [u32; 8], own: [[u32; 8]; DEPTH]) -> bool {
    let path = own;
    // start at the empty value: a constant, the wallet can't choose it
    let mut node = [0u32; 8];
    // at level k, bit k of the handle decides whether the node is the left (0) or the right (1) child
    let mut index = handle;
    for sibling in path {
        let (left, right) = tree_swap(node, sibling, index);
        node = node_hash(left, right);
        index = index >> 1u8;
    }
    // below 32 levels the handle must fit into the tree: its bits above the depth are 0 (at depth 32 this is free)
    (node == revocation_root) & (index == 0u32)
}
