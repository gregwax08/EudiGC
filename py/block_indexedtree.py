# Block "indexedtree": check 4 with an indexed Merkle tree over the revoked handles (thesis 6.4.6), a data structure
# of Tzialla, Kothapalli, Parno, Setty (ePrint 2021/1263) and of Aztec's nullifier tree (Aztec docs). Every leaf is
# (v, next): a revoked handle and the next larger revoked handle, in a sorted linked list; the first leaf is (0, ...)
# (handles start at 1), the last leaf's next is END = 2^32 - 1 (never a handle). Leaves are appended in the order of
# insertion, so a revocation changes the low leaf of the new handle and appends one leaf. The wallet shows its low
# leaf (v < x < next), its position and its path; the relying party inputs the root of the scheduled version.
# Circuit: garble/indexedtree.garble.rs. For big trees (hundreds of thousands of revoked handles) only the wallets'
# low leaves are real, every other node is random (the circuit only sees one path).

import secrets

import lit
import sha256
from blocks import RevocationBlock, read_garble, register
from sha256 import sha256_words
from trees import EMPTY, VirtualTree, compute_root, random_filler, tree_functions

END = 2 ** 32 - 1
START_LEAF = (0, END)


def leaf_hash(leaf):
    value, next_value = leaf
    return sha256_words(value.to_bytes(4, "big") + next_value.to_bytes(4, "big"))


def find_low_leaf(leaves, handle):
    # the position of the leaf with the largest value below the handle
    position = 0
    for i, (value, _) in enumerate(leaves):
        if leaves[position][0] < value < handle:
            position = i
    return position


def revoke(leaves, handle):
    # insert a revoked handle: its low leaf now points to it, its own leaf takes over the old next (appended)
    low = find_low_leaf(leaves, handle)
    value, next_value = leaves[low]
    if next_value == handle:
        raise ValueError(f"{handle} is already revoked")
    leaves = list(leaves)
    leaves[low] = (value, handle)
    leaves.append((handle, next_value))
    return leaves


def in_gap(leaf, handle):
    value, next_value = leaf
    return value < handle < next_value


@register
class IndexedTreeBlock(RevocationBlock):
    id = "indexedtree"
    title = "check 4, indexed tree (6.4.6): a low leaf v < handle < next is in the tree of the revoked handles"

    def __init__(self, params):
        super().__init__(params)
        self.depth = params["indexedtree_depth"]

    def sizes(self):
        return {"depth": self.depth}

    def handle_range(self):
        # handles from 1 (0 is the value of the first leaf) to below END
        return 1, min(2 ** self.p["handle_bits"], END)

    def rp_type(self):
        # the scheduled revocation root
        return "[u32; 8]"

    def wallet_type(self):
        # (low leaf (v, next), its position, its path)
        return f"((u32, u32), u32, [[u32; 8]; {self.depth}])"

    def functions(self):
        return (sha256.sha_functions() + tree_functions()
                + [("indexedtree", read_garble("indexedtree.garble.rs", DEPTH=self.depth))])

    def setup(self, world):
        # version v - 1: the other revoked handles; version v, the scheduled one: also the revoked wallet's handle. The
        # revoked wallet shows its low leaf of version v - 1 with its path in version v (data "indexedtree"), and
        # keeps that low leaf with its path of version v - 1 (data "indexedtree_before", for the negative tests)
        if self.p["revoked"] + 1 <= 2 ** 12:
            self.setup_whole(world)
        else:
            self.setup_virtual(world)

    def padded(self, hashes):
        # the slots after the last leaf are empty (8 zero words)
        return {i: hashes.get(i, EMPTY) for i in range(2 ** self.depth)}

    def setup_whole(self, world):
        # the whole tree: the other revoked handles and the revoked wallet's in random order, the wallet's last
        revoked_wallets = self.revoked_wallets(world)
        others = self.other_handles(world, max(0, self.p["revoked"] - len(revoked_wallets)))
        leaves = [START_LEAF]
        for handle in others:
            leaves = revoke(leaves, handle)

        def tree(leaves):
            return VirtualTree(self.padded({i: leaf_hash(l) for i, l in enumerate(leaves)}), self.depth,
                               lambda level, index: EMPTY)
        before = tree(leaves)
        for wallet in revoked_wallets:
            position = find_low_leaf(leaves, wallet.handle)
            wallet.data["indexedtree_before"] = (leaves[position], position, before.path(position))
            leaves = revoke(leaves, wallet.handle)
            wallet.data["indexedtree_new"] = (position, len(leaves) - 1)
        scheduled = tree(leaves)
        for wallet in revoked_wallets:
            # its new low leaf (v, x) and its own leaf (x, next) with their paths in the scheduled version
            low, own = wallet.data.pop("indexedtree_new")
            wallet.data["indexedtree_now"] = [(leaves[p], p, scheduled.path(p)) for p in (low, own)]
        for wallet in world.wallets.values():
            if wallet.name == "revoked":
                low, position, _ = wallet.data["indexedtree_before"]
                wallet.data["indexedtree"] = (low, position, scheduled.path(position))
            else:
                position = find_low_leaf(leaves, wallet.handle)
                wallet.data["indexedtree"] = (leaves[position], position, scheduled.path(position))
        world.revocation_root = scheduled.root

    def setup_virtual(self, world):
        # a big tree: only the wallets' low leaves are real, everything else is random. A valid wallet gets a gap
        # around its handle; the revoked wallet's old low leaf (v, next) becomes (v, x) and its own leaf (x, next) is
        # appended at a free position. (The gaps are independent: two test handles less than ~2,000 apart could get
        # contradicting ones. With 32-bit handles this practically never happens, and every wallet only shows its own
        # leaves, so neither the results nor the gates depend on it.)
        filler = random_filler()
        positions = secrets.SystemRandom().sample(range(2 ** self.depth), len(world.wallets) + 1)
        spare = positions.pop()
        leaves = {}
        for wallet, position in zip(world.wallets.values(), positions):
            x = wallet.handle
            low = (max(0, x - 1 - secrets.randbelow(1000)), min(END, x + 1 + secrets.randbelow(1000)))
            leaves[position] = low
        before = VirtualTree({p: leaf_hash(l) for p, l in leaves.items()}, self.depth, filler)
        for wallet, position in zip(world.wallets.values(), positions):
            if wallet.name == "revoked":
                low = leaves[position]
                wallet.data["indexedtree_before"] = (low, position, before.path(position))
                leaves[position] = (low[0], wallet.handle)
                leaves[spare] = (wallet.handle, low[1])
        scheduled = VirtualTree({p: leaf_hash(l) for p, l in leaves.items()}, self.depth, filler)
        for wallet, position in zip(world.wallets.values(), positions):
            if wallet.name == "revoked":
                wallet.data["indexedtree_now"] = [(leaves[p], p, scheduled.path(p)) for p in (position, spare)]
        for wallet, position in zip(world.wallets.values(), positions):
            low = wallet.data["indexedtree_before"][0] if wallet.name == "revoked" else leaves[position]
            wallet.data["indexedtree"] = (low, position, scheduled.path(position))
        world.revocation_root = scheduled.root

    def rp_literal(self, world):
        return lit.u32s(world.revocation_root)

    def wallet_literal(self, world, wallet):
        (value, next_value), position, path = wallet.data["indexedtree"]
        return f"(({value}u32, {next_value}u32), {position}u32, {lit.u32s_list(path)})"

    def revoked_cases(self, world, wallet):
        def literal(data):
            (value, next_value), position, path = data
            return f"(({value}u32, {next_value}u32), {position}u32, {lit.u32s_list(path)})"
        low_now, own_now = wallet.data["indexedtree_now"]
        return [("its old low leaf with the path of the scheduled version", literal(wallet.data["indexedtree"])),
                ("its old low leaf with the path of the version before", literal(wallet.data["indexedtree_before"])),
                ("the new low leaf (v, x) with its path (x < next fails)", literal(low_now)),
                ("its own leaf (x, next) with its path (v < x fails)", literal(own_now))]

    def expected(self, world, wallet):
        low, position, path = wallet.data["indexedtree"]
        return (in_gap(low, wallet.shown().handle)
                and compute_root(leaf_hash(low), position, path) == world.revocation_root)

    def estimate(self):
        # the low leaf + one compression per level, the swap per level, the root and the gap comparisons
        return sha256.sha_estimate(self.depth + 1, 256 * (self.depth + 1) + 200)
