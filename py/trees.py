# The Merkle trees of the Python side (batch issuance and the three revocation trees): whole trees (setup_tree), and
# trees where only the paths of a few leaves are computed (VirtualTree).
#
# VirtualTree: every subtree without one of these leaves is replaced by filler(level, index). With the default hashes
# of a sparse tree as filler this IS the sparse tree; with random hashes it stands for a tree of millions of other
# leaves that the circuit never sees (it only gets one path). Cost: depth hashes per leaf instead of 2^depth.

import secrets

from sha256 import node_hash, words

EMPTY = [0] * 8


def random_filler():
    # random node values, but the same value every time the same node is asked for (so a tree rebuilt after a
    # revocation keeps all other subtrees)
    cache = {}

    def filler(level, index):
        if (level, index) not in cache:
            cache[(level, index)] = words(secrets.token_bytes(32))
        return cache[(level, index)]
    return filler


def default_filler(empty_leaf=EMPTY):
    # the sparse tree: an empty subtree of height l has the hash d_l, d_0 = the empty leaf, d_(l+1) = H(d_l, d_l)
    defaults = [empty_leaf]

    def filler(level, index):
        while len(defaults) <= level:
            defaults.append(node_hash(defaults[-1], defaults[-1]))
        return defaults[level]
    return filler


class VirtualTree:
    def __init__(self, leaves, depth, filler):
        # leaves: {position: leaf hash}
        self.depth = depth
        self.filler = filler
        self.nodes = [dict(leaves)]
        for level in range(depth):
            below = self.nodes[-1]
            parents = {}
            for index in {i >> 1 for i in below}:
                left = below.get(2 * index, None) or filler(level, 2 * index)
                right = below.get(2 * index + 1, None) or filler(level, 2 * index + 1)
                parents[index] = node_hash(left, right)
            self.nodes.append(parents)
        self.root = self.nodes[-1][0] if self.nodes[-1] else filler(depth, 0)

    def path(self, position):
        path = []
        for level in range(self.depth):
            sibling = (position >> level) ^ 1
            path.append(self.nodes[level].get(sibling, None) or self.filler(level, sibling))
        return path


def tree_functions():
    # the Garble tree parts every tree block shares: node_hash and tree_swap (garble/tree.garble.rs)
    from blocks import read_garble
    return [("tree", read_garble("tree.garble.rs"))]


def setup_tree(leaves, depth, empty):
    # the levels of a whole tree: level 0 = the leaves (padded with `empty` up to 2^depth), the last level = [root]
    if len(leaves) > 2 ** depth:
        raise ValueError(f"{len(leaves)} leaves don't fit into depth {depth}")
    level = list(leaves) + [empty] * (2 ** depth - len(leaves))
    levels = [level]
    while len(level) > 1:
        level = [node_hash(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        levels.append(level)
    return levels


def setup_path(levels, index):
    # the authentication path of the leaf at `index`: its sibling on every level, from the leaf up
    path = []
    for level in levels[:-1]:
        path.append(level[index ^ 1])
        index //= 2
    return path


def compute_root(leaf, index, path):
    # the root a leaf leads to along a path: bit k of the index says whether the node is the left (0) or the right (1)
    # child on level k
    node = leaf
    for sibling in path:
        node = node_hash(node, sibling) if index & 1 == 0 else node_hash(sibling, node)
        index >>= 1
    return node
