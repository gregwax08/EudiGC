# Block "statuslist": check 4 with the Token Status List (thesis 6.2; draft-ietf-oauth-status-list).
# The revocation manager publishes a signed bit
# array, one bit per credential, set for a revoked credential; the credential holds the position of its entry (its
# revocation handle). The relying party inputs the whole list (a public value; its signature would be checked outside
# the circuit, not simulated here: ReadMe.md "What is not implemented"), the position stays hidden: the circuit reads the list
# with a tree of multiplexers.
#
# The multiplexer of 6.2: mux(a0, a1, s) = a0 ^ (s & (a0 ^ a1)) = a_s, one AND gate (Kolesnikov, Schneider, ICALP 2008).
# The first layer takes the entries
# in pairs and selects with the last binary digit of the position, every further layer with the next bit; the root
# outputs the status bit. Every entry enters the tree and the gates are the same for every position. A list of n
# entries needs n - 1 multiplexers, n - 1 AND gates. (garble_lang's own index operator list[position] builds the same
# tree with a multiplexer of 2 AND gates, ~2 n AND gates.)
# A list whose length is not a power of two is padded with "revoked" entries (constants: a multiplexer over two
# constants costs nothing), and the position's bits above the tree must be 0: a position >= n is rejected.
# The circuit is written by this module, one array literal per layer.

from blocks import RevocationBlock, register


def tree_levels(n):
    return max(1, (n - 1).bit_length())


def and_gates(n):
    # the AND gates of the circuit, counted from its structure: on layer j there are ceil(n / 2^j) multiplexers with at
    # least one entry of the list below them (one AND gate each; a multiplexer over two padding constants costs
    # nothing), plus the check that the position's bits from k on are 0 (32 - k bits). For n a power of two:
    # n - 1 + 32 - k. Checked against compiled circuits (py/table.py, py/negative.py)
    k = tree_levels(n)
    return sum(-(-n // 2 ** j) for j in range(1, k + 1)) + 32 - k


def gate_counts(n):
    # all gates of the circuit, counted from its structure like and_gates. Of the multiplexers with an entry below
    # them, n - 1 have two entries below them (2 XOR each) and the others have the padding constant "true" as a1
    # (a0 ^ (s & !a0): 1 XOR and 1 NOT each). Plus the position check (32 - k NOT), the negated status bit (1 NOT) and
    # one XOR and one NOT that garble_lang adds to every circuit. Checked against compiled circuits
    # with 3, 100 and 1,024 entries (py/negative.py statuslist_formula_test)
    k = tree_levels(n)
    one_sided = and_gates(n) - (32 - k) - (n - 1)
    gates = {"and": and_gates(n), "xor": 2 * (n - 1) + one_sided + 1, "not": (32 - k) + 1 + one_sided + 1}
    return {**gates, "gates": sum(gates.values())}


def statuslist_function(n):
    # Garble: check_statuslist(handle, list) -> the entry at position handle is 0 (not revoked)
    k = tree_levels(n)
    size = 2 ** k
    lines = ["// one multiplexer of thesis 6.2: a0 if s is 0, a1 if s is 1, one AND gate",
             "fn statuslist_mux(a0: bool, a1: bool, s: bool) -> bool {",
             "    a0 ^ (s & (a0 ^ a1))",
             "}",
             "",
             f"// check 4 with the status list: {n} entries (true = revoked), a tree of {k} layers of multiplexers",
             f"fn check_statuslist(handle: u32, list: [bool; {n}]) -> bool {{"]
    # layer 0: the entries, padded with "revoked" up to 2^k
    entries = [f"list[{i}usize]" if i < n else "true" for i in range(size)]
    for level in range(k):
        lines.append(f"    // layer {level + 1}: bit {level} of the position selects within the pairs")
        lines.append(f"    let s{level} = ((handle >> {level}u8) & 1u32) == 1u32;")
        if level == 0:
            pairs = [(entries[2 * i], entries[2 * i + 1]) for i in range(size // 2)]
        else:
            pairs = [(f"l{level}[{2 * i}usize]", f"l{level}[{2 * i + 1}usize]") for i in range(size // 2 ** (level + 1))]
        cells = ", ".join(f"statuslist_mux({a0}, {a1}, s{level})" for a0, a1 in pairs)
        lines.append(f"    let l{level + 1} = [{cells}];")
    lines.append(f"    // not revoked, and the position lies inside the tree (its bits from {k} on are 0)")
    lines.append(f"    ((handle >> {k}u8) == 0u32) & !l{k}[0usize]")
    lines.append("}")
    return "\n".join(lines) + "\n"


@register
class StatusListBlock(RevocationBlock):
    id = "statuslist"
    title = "check 4, status list (6.2): the entry at the hidden position, read with a multiplexer tree"

    def __init__(self, params):
        super().__init__(params)
        self.size = params["statuslist_size"]

    def sizes(self):
        return {"entries": self.size}

    def handle_range(self):
        # the handle is the position of the credential's entry in the list
        return 0, self.size

    def rp_type(self):
        return f"[bool; {self.size}]"

    def functions(self):
        return [("statuslist", statuslist_function(self.size))]

    def setup(self, world):
        # the list: 0 = valid, 1 = revoked; the revoked wallet and other people's credentials up to the revoked share
        status = bytearray(self.size)
        revoked = round(self.size * self.p["revoked_share"])
        for wallet in self.revoked_wallets(world):
            status[wallet.handle] = 1
        for handle in self.other_handles(world, max(0, revoked - len(self.revoked_wallets(world)))):
            status[handle] = 1
        world.status_list = status

    def rp_literal(self, world):
        words = ("false", "true")
        return "[" + ", ".join(words[b] for b in world.status_list) + "]"

    def expected(self, world, wallet):
        handle = wallet.shown().handle
        return handle < self.size and world.status_list[handle] == 0

    def revoked_cases(self, world, wallet):
        return [("its entry, set in the list", None)]

    def analytic(self):
        return {**gate_counts(self.size),
                "source": f"exact count from the structure of the multiplexer tree ({tree_levels(self.size)} layers)"}

    def estimate(self):
        # ~3 gates per entry (2 XOR and 1 AND per multiplexer)
        return {"and": and_gates(self.size), "gates": 3 * self.size + 100}
