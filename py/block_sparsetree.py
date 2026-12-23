# Block "sparsetree": check 4 with a sparse Merkle tree (thesis 6.4.5; Dahlberg, Pulls, Peeters, NordSec 2016).
# One leaf for every possible revocation handle,
# the position of a leaf is the handle: revoked handles have the marked leaf MARKED_LEAF, all others the empty value
# (8 zero words). The wallet proves that the leaf at its handle is still empty; it inputs only the path, the
# direction bits come from the handle. The depth is the bit length of the handle (handle_bits), independent of how many
# are revoked. The relying party inputs the root of the scheduled version. Circuit: garble/sparsetree.garble.rs.

import lit
import sha256
from blocks import RevocationBlock, read_garble, register
from sha256 import sha256_words
from trees import EMPTY, VirtualTree, compute_root, default_filler, random_filler, tree_functions

# the marked leaf of a revoked handle (a public constant, different from the empty value)
MARKED_LEAF = sha256_words(b"EudiGC revoked")

# up to this many revoked handles the tree is the exact sparse tree (default hashes for every empty subtree); above,
# the subtrees away from the wallets' paths are random (they would hold the other marked leaves)
EXACT_LIMIT = 4096


@register
class SparseTreeBlock(RevocationBlock):
    id = "sparsetree"
    title = "check 4, sparse tree (6.4.5): the leaf at the credential's handle is still empty"

    def __init__(self, params):
        super().__init__(params)
        self.depth = params["sparsetree_depth"]

    def sizes(self):
        return {"depth": self.depth}

    def handle_range(self):
        return 0, 2 ** self.depth

    def rp_type(self):
        # the scheduled revocation root
        return "[u32; 8]"

    def wallet_type(self):
        # the path from the leaf at the handle
        return f"[[u32; 8]; {self.depth}]"

    def functions(self):
        return (sha256.sha_functions() + tree_functions()
                + [("sparsetree", read_garble("sparsetree.garble.rs", DEPTH=self.depth))])

    def setup(self, world):
        # version v - 1: the other revoked handles are marked; version v, the scheduled one: also the revoked wallet's.
        # The revoked wallet has its path of version v (data "sparsetree"; its leaf is marked, so the empty leaf
        # doesn't lead to the root) and keeps its path of version v - 1 (data "sparsetree_before", for the negative
        # tests)
        revoked = self.p["revoked"]
        leaves = {w.handle: EMPTY for w in world.wallets.values()}
        if revoked <= EXACT_LIMIT:
            for handle in self.other_handles(world, max(0, revoked - len(self.revoked_wallets(world)))):
                leaves[handle] = MARKED_LEAF
            filler = default_filler()
        else:
            filler = random_filler()
        before = VirtualTree(leaves, self.depth, filler)
        for wallet in self.revoked_wallets(world):
            wallet.data["sparsetree_before"] = before.path(wallet.handle)
            leaves[wallet.handle] = MARKED_LEAF
        scheduled = VirtualTree(leaves, self.depth, filler)
        for wallet in world.wallets.values():
            wallet.data["sparsetree"] = scheduled.path(wallet.handle)
        world.revocation_root = scheduled.root

    def rp_literal(self, world):
        return lit.u32s(world.revocation_root)

    def wallet_literal(self, world, wallet):
        return lit.u32s_list(wallet.data["sparsetree"])

    def revoked_cases(self, world, wallet):
        return [("its path in the scheduled version (its leaf is marked)", lit.u32s_list(wallet.data["sparsetree"])),
                ("its path of the version before (empty leaf then)", lit.u32s_list(wallet.data["sparsetree_before"]))]

    def expected(self, world, wallet):
        handle = wallet.shown().handle
        return handle < 2 ** self.depth and compute_root(EMPTY, handle, wallet.data["sparsetree"]) == world.revocation_root

    def estimate(self):
        # one compression per level (the empty leaf is a constant), the swap per level and the root comparison
        return sha256.sha_estimate(self.depth, 256 * (self.depth + 1))
