# Block "batch": check 2 with Merkle batch issuance (thesis 5.2). The issuer collects the credentials of a batch as the
# leaves of a Merkle tree of fixed depth (leaf = SHA-256 of the credential, py/credential.py; unused leaves random) and
# signs only the root; all signed roots form the root list. The circuit hashes the credential into its leaf, hashes up
# along the authentication path (one hash per level, the bits of the leaf index decide left or right) and compares
# the result with every root of the list. Circuit: garble/batch.garble.rs + the leaf (py/credential.py) + SHA-256 +
# the tree parts (garble/tree.garble.rs).
# The issuer signs every root (ES256); the relying party verifies the signatures outside the circuit before it inputs
# the root list (verified_root_list), the list is the same for every wallet. The leaf index, the authentication path
# and the computed root stay hidden.
#
# The depth of the batch trees (batch_depth = "auto"): the thesis fixes the depth in the circuit but gives no value.
# The circuit costs C + d * L + m * R AND gates for depth d and a root list of m = ceil(N / 2^d) roots (N credentials):
# L = one tree level (one SHA-256 compression + the swap), R = one root comparison (LEVEL_AND, ROOT_AND below,
# measured: tests check them against compiled circuits). One more level costs L and halves the root list, which saves
# about R * m / 2; so deepening pays while the list has more than 2 L / R roots (176). At the depth with the
# fewest AND gates the root list has between L / R and 2 L / R roots (88 to 176; one more by rounding, fewer
# only below 176 credentials), whatever N: d ~ log2(N R ln 2 / L).
# 80M credentials: depth 19, 153 roots. The depth is at least 1 (with depth 0 the "roots" would be the leaves).

import math
import secrets

import credential as cred
import ec
import lit
import sha256
from blocks import Block, read_garble, register
from sha256 import words
from trees import VirtualTree, compute_root, random_filler, setup_path, setup_tree, tree_functions

# AND gates of one tree level (node_hash = one SHA-256 compression + the swap) and of one root comparison (256-bit
# equality + the OR into "found"), measured at every depth and list length; checked by a test (py/negative.py)
LEVEL_AND = 22_528
ROOT_AND = 256

# above this many credentials the trees are not built in Python, only along the test wallets' paths (the circuit
# only ever sees one path)
BUILD_LIMIT = 2 ** 16


def batch_cost(n, depth):
    # the AND gates that depend on the depth: d levels + a root list of ceil(n / 2^d) roots
    return depth * LEVEL_AND + math.ceil(n / 2 ** depth) * ROOT_AND


def issuance_size(params):
    # (depth, length of the root list) for the credentials: "auto" = the depth with the fewest AND gates (see above)
    n = params["credentials"]
    depth = params["batch_depth"]
    if depth == "auto":
        depth = min(range(1, 33), key=lambda d: batch_cost(n, d))
    depth = int(depth)
    trees = params["batch_roots"]
    trees = math.ceil(n / 2 ** depth) if trees == "auto" else int(trees)
    return depth, trees


def issuer_key(curve):
    from block_direct import issuer_key as key
    return key(curve)


def root_z(curve, root):
    # ECDSA's z of the issuer's signature on a root: SHA-256 of its 32 bytes (ES256)
    return ec.hash_to_z(curve, b"".join(w.to_bytes(4, "big") for w in root))


class RootListError(Exception):
    pass


def verified_root_list(world):
    # the relying party, outside the circuit: every root of the list must carry a valid signature of the issuer,
    # else it doesn't use the list
    issuer = issuer_key(world.curve)
    for root, (r, s) in zip(world.root_list, world.root_signatures, strict=True):
        if not ec.verify(world.curve, issuer[1], root_z(world.curve, root), r, s):
            raise RootListError("a root of the root list has no valid signature of the issuer")
    return world.root_list


@register
class BatchBlock(Block):
    id = "batch"
    kind = "presentation"
    title = "check 2, Merkle batch issuance (5.2): the credential's leaf hashes to a root of the root list"
    shared = ("birth", "valid_from", "valid_until", "handle", "dev_x", "dev_y")

    def __init__(self, params):
        super().__init__(params)
        import ec
        self.curve = ec.get_curve(params["curve"])
        self.depth, self.roots = issuance_size(params)

    def sizes(self):
        return {"depth": self.depth, "roots": self.roots, "curve": self.curve.name}

    def rp_type(self):
        # the root list
        return f"[[u32; 8]; {self.roots}]"

    def wallet_type(self):
        # (leaf index, authentication path)
        return f"(u32, [[u32; 8]; {self.depth}])"

    def functions(self):
        return (sha256.sha_functions() + tree_functions() + cred.helper_functions()
                + [cred.leaf_function(self.curve),
                   ("batch", read_garble("batch.garble.rs", CURVE_BITS=self.curve.bits,
                                         LEAF_FN=cred.leaf_function(self.curve)[0], DEPTH=self.depth,
                                         ROOTS=self.roots))])

    def estimate(self):
        # the leaf and one compression per level (+ the swap), then the comparison with every root of the list
        compressions = cred.compressions(cred.credential_length(self.curve)) + self.depth
        return sha256.sha_estimate(compressions, 256 * self.depth + ROOT_AND * self.roots)

    def setup(self, world):
        # the issuer's batch trees: the test wallets' leaves at random places among all credentials, the other leaves
        # are other people's credentials or unused (random here). Above BUILD_LIMIT only the trees with test wallets in
        # them are built, and only along their paths (trees.VirtualTree, every other node random): each such root
        # comes from all test wallets in its tree, so every wallet's path leads to the root of its tree
        n = self.p["credentials"]
        everyone = list(world.wallets.values())
        leaves_of = {w.name: cred.leaf(w.credential(), world.curve) for w in everyone}
        # forged_sig's credential was never issued: it is in no tree of the issuer
        issued = [w for w in everyone if w.name != "forged_sig"]
        size = 2 ** self.depth
        if n <= BUILD_LIMIT:
            places = secrets.SystemRandom().sample(range(min(n, self.roots * size)), len(issued))
            leaves = [words(secrets.token_bytes(32)) for _ in range(self.roots * size)]
            for wallet, place in zip(issued, places):
                leaves[place] = leaves_of[wallet.name]
            roots = []
            for t in range(self.roots):
                levels = setup_tree(leaves[t * size:(t + 1) * size], self.depth, None)
                roots.append(levels[-1][0])
                for wallet, place in zip(issued, places):
                    if place // size == t:
                        wallet.data["batch"] = (place % size, setup_path(levels, place % size))
        else:
            places = secrets.SystemRandom().sample(range(min(n, self.roots * size)), len(issued))
            members = {}
            for wallet, place in zip(issued, places):
                members.setdefault(place // size, []).append((place % size, wallet))
            roots = [words(secrets.token_bytes(32)) for _ in range(self.roots)]
            for t, inside in members.items():
                tree = VirtualTree({index: leaves_of[w.name] for index, w in inside}, self.depth, random_filler())
                roots[t] = tree.root
                for index, w in inside:
                    w.data["batch"] = (index, tree.path(index))
        world.root_list = roots
        # the issuer signs every root; the relying party checks the signatures before it uses the list
        issuer = issuer_key(world.curve)
        world.root_signatures = [ec.sign(world.curve, issuer[0], root_z(world.curve, r)) for r in roots]
        # forged_sig made its own tree: a path to a root of its own, which is not in the root list
        for wallet in everyone:
            if wallet.name == "forged_sig":
                wallet.data["batch"] = (secrets.randbelow(size), [words(secrets.token_bytes(32))
                                                                   for _ in range(self.depth)])

    def rp_literal(self, world):
        return lit.u32s_list(verified_root_list(world))

    def wallet_literal(self, world, wallet):
        leaf_index, auth_path = wallet.data["batch"]
        return f"({leaf_index}u32, {lit.u32s_list(auth_path)})"

    def expected(self, world, wallet):
        leaf_index, auth_path = wallet.data["batch"]
        return compute_root(cred.leaf(wallet.shown(), world.curve), leaf_index, auth_path) in world.root_list
