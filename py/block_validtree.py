# Block "validtree": check 4 with a Merkle tree over the valid credentials (thesis 6.4.4). Every credential gets a fixed
# leaf position at issuance, its leaf holds SHA-256 of its revocation handle; revoking overwrites the leaf with a
# public constant (REVOKED_LEAF), so a revoked credential no longer has a path to the root. Positions that are not
# issued yet hold the same constant. The relying party inputs the root of the scheduled version (6.4.3); the wallet
# inputs its leaf position and its path. Circuit: garble/validtree.garble.rs + SHA-256 + the tree parts.

import secrets

import lit
import sha256
from blocks import RevocationBlock, read_garble, register
from sha256 import sha256_words
from trees import EMPTY, VirtualTree, compute_root, random_filler, tree_functions

# the public constant of a revoked (or not yet issued) leaf: 8 zero words. A handle hashing to it would be a preimage
# of SHA-256
REVOKED_LEAF = EMPTY


def leaf(handle):
    return sha256_words(handle.to_bytes(4, "big"))


@register
class ValidTreeBlock(RevocationBlock):
    id = "validtree"
    title = "check 4, tree over the valid credentials (6.4.4): the credential's leaf is still in the tree"

    def __init__(self, params):
        super().__init__(params)
        self.depth = params["validtree_depth"]

    def sizes(self):
        return {"depth": self.depth}

    def rp_type(self):
        # the scheduled revocation root
        return "[u32; 8]"

    def wallet_type(self):
        # (leaf position, path)
        return f"(u32, [[u32; 8]; {self.depth}])"

    def functions(self):
        return (sha256.sha_functions() + tree_functions()
                + [("validtree", read_garble("validtree.garble.rs", DEPTH=self.depth))])

    def setup(self, world):
        # version v - 1: all valid credentials (the test wallets' at random positions). Version v, the scheduled one:
        # the revoked wallet's leaf is overwritten with REVOKED_LEAF. The revoked wallet keeps the path it had in
        # version v - 1 (data "validtree"); its path in version v is kept too (data "validtree_now", for the negative
        # tests). Small trees are built completely, big ones only along the wallets' paths
        wallets = list(world.wallets.values())
        positions = secrets.SystemRandom().sample(range(2 ** self.depth), len(wallets))
        valid = min(self.p["valid"], 2 ** self.depth)
        if 2 ** self.depth <= 2 ** 16:
            # after the revocation `valid` leaves are left: the test wallets that stay valid and these others
            staying = len(wallets) - len(self.revoked_wallets(world))
            others = self.other_handles(world, max(0, valid - staying))
            free = [i for i in range(2 ** self.depth) if i not in set(positions)]
            leaves = {pos: REVOKED_LEAF for pos in free}
            for pos, handle in zip(free, others):
                leaves[pos] = leaf(handle)

            def filler(level, index):
                return REVOKED_LEAF
        else:
            leaves = {}
            filler = random_filler()
        for wallet, pos in zip(wallets, positions):
            leaves[pos] = leaf(wallet.handle)
        before = VirtualTree(leaves, self.depth, filler)
        for wallet, pos in zip(wallets, positions):
            wallet.data["validtree"] = (pos, before.path(pos))
        for wallet in self.revoked_wallets(world):
            leaves[wallet.data["validtree"][0]] = REVOKED_LEAF
        scheduled = VirtualTree(leaves, self.depth, filler)
        for wallet, pos in zip(wallets, positions):
            if wallet.name == "revoked":
                wallet.data["validtree_now"] = (pos, scheduled.path(pos))
            else:
                wallet.data["validtree"] = (pos, scheduled.path(pos))
        world.revocation_root = scheduled.root

    def rp_literal(self, world):
        return lit.u32s(world.revocation_root)

    def wallet_literal(self, world, wallet):
        pos, path = wallet.data["validtree"]
        return f"({pos}u32, {lit.u32s_list(path)})"

    def revoked_cases(self, world, wallet):
        def literal(data):
            pos, path = data
            return f"({pos}u32, {lit.u32s_list(path)})"
        return [("its leaf and path of the version before (valid then)", literal(wallet.data["validtree"])),
                ("its path in the scheduled version (its leaf is the constant now)",
                 literal(wallet.data["validtree_now"]))]

    def expected(self, world, wallet):
        pos, path = wallet.data["validtree"]
        return compute_root(leaf(wallet.shown().handle), pos, path) == world.revocation_root

    def estimate(self):
        # the leaf + one compression per level, the swap per level and the root comparison
        return sha256.sha_estimate(self.depth + 1, 256 * (self.depth + 1))
