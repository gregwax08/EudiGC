// Check 2 of the protocol with Merkle batch issuance (thesis 5.2, 7.1): the credential's digest hashes along the
// authentication path to a listed root.
// The issuer puts the digest of every credential of a batch as a leaf into a Merkle tree of fixed depth and signs only
// the root; the signed roots form the root list. Party 0 (relying party) inputs the root list (a public value: its
// signatures are checked outside the circuit, the list is the same for every wallet). The wallet inputs the leaf
// index and the authentication path; both stay hidden, as does the computed root.
// py/block_batch.py replaces CURVE_BITS, LEAF_FN (credential_leaf_<bits>), DEPTH (levels per tree) and ROOTS
// (length of the root list).

fn check_batch(birth: (u16, u8, u8), valid_from: (u16, u8, u8), valid_until: (u16, u8, u8), handle: u32,
               dev_x: [bool; CURVE_BITS], dev_y: [bool; CURVE_BITS], root_list: [[u32; 8]; ROOTS],
               own: (u32, [[u32; 8]; DEPTH])) -> bool {
    let (leaf_index, auth_path) = own;
    // the circuit computes the leaf itself from the credential's values, so the wallet can't input another leaf
    let mut node = LEAF_FN(birth, valid_from, valid_until, handle, dev_x, dev_y);
    let mut index = leaf_index;
    // one hash per level: bit k of the leaf index says whether the node is the left (0) or the right (1) child
    for sibling in auth_path {
        let (left, right) = tree_swap(node, sibling, index);
        node = node_hash(left, right);
        index = index >> 1u8;
    }
    // the computed root is compared with every root of the list, so the circuit doesn't reveal which one matches
    let mut found = false;
    for root in root_list {
        found = found | (root == node);
    }
    found
}
