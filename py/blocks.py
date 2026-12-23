# The building blocks and how a block becomes a circuit.
#
# Every block is a Garble function
#     fn check_<name>(<the shared values it needs>, v: <relying party input>, own: <its own wallet input>) -> bool
# (v = the relying party's input, party 0; own = the block's own wallet input, party 1)
# plus the helper functions it calls. The shared values are the credential's values (py/credential.py), which several
# blocks read, and the issuer's signature of the direct solution:
#     birth        (u16, u8, u8)   date of birth (year, month, day)              (age, presentation)
#     valid_from   (u16, u8, u8)   validity period                               (age, presentation)
#     valid_until  (u16, u8, u8)
#     handle       u32             revocation handle                             (presentation, revocation)
#     dev_x, dev_y [bool; B]       device public key, lowest bit first           (presentation, device binding)
#     issuer_r,    [bool; NB]      the issuer's signature (direct solution)      (direct presentation, its key binding
#     issuer_s                                                                    JWT in the device binding)
# In the whole protocol (py/protocol.py) every block gets the same wires for these values: all checks read the same
# credential (thesis 7.1). A block alone gets them from its own wallet input.

import os

from config import GARBLE_DIR

SHARED_ORDER = ["birth", "valid_from", "valid_until", "handle", "dev_x", "dev_y", "issuer_r", "issuer_s"]


def shared_types(curve):
    date = "(u16, u8, u8)"
    return {"birth": date, "valid_from": date, "valid_until": date, "handle": "u32",
            "dev_x": f"[bool; {curve.bits}]", "dev_y": f"[bool; {curve.bits}]",
            "issuer_r": f"[bool; {curve.n_bits}]", "issuer_s": f"[bool; {curve.n_bits}]"}


def read_garble(name, **tokens):
    # a hand-written circuit part from garble/, with its size tokens (e.g. ISSUANCE_DEPTH) replaced by numbers
    import re
    with open(os.path.join(GARBLE_DIR, name), encoding="utf8") as f:
        text = f.read()
    for token, value in tokens.items():
        text = re.sub(rf"\b{token}\b", str(value), text)
    return text


class Block:
    id = ""            # e.g. "age", "batch"
    kind = ""          # age | device | presentation | revocation
    title = ""
    shared = ()        # the shared values the check function takes, in SHARED_ORDER

    def __init__(self, params):
        self.p = params

    # --- the circuit ---------------------------------------------------------------------------------------------
    def rp_type(self):
        return "()"

    def wallet_type(self):
        return "()"

    def functions(self):
        # helper functions as a list of (name, source); the same name means the same function, so combined circuits
        # keep only one copy
        return []

    def check_fn(self):
        # the check function, if it is not already part of functions()
        return ""

    def sizes(self):
        # the size parameters that change the circuit, for file names and reports
        return {}

    # --- the data --------------------------------------------------------------------------------------------------
    def setup(self, world):
        # issuer side: build what the block needs for all wallets of the world (keys, trees, lists, ...)
        pass

    def rp_literal(self, world):
        return "()"

    def wallet_literal(self, world, wallet):
        return "()"

    def expected(self, world, wallet):
        # the Python reference: what the circuit must output for this wallet
        raise NotImplementedError

    # --- sizes for the memory guard and the analytic counts ---------------------------------------------------------
    def estimate(self):
        # rough {"and": ..., "gates": ...} before compiling, for the memory guard (runner.fits) and the estimate of the
        # combined circuit (protocol.estimate_sum, so every block needs one). Optional "bytes_per_gate": garble_lang's
        # RAM per gate for this kind of circuit (default runner.BYTES_PER_GATE)
        raise NotImplementedError(f"block {self.id} has no estimate()")

    def analytic(self):
        # the exact or extrapolated count for sizes that can't be compiled, as a dict with "and", "gates",
        # "source" (how it was obtained); None if the block always compiles
        return None

    # --- helpers ---------------------------------------------------------------------------------------------------
    def name_tag(self):
        parts = [self.id] + [f"{k}{v}" for k, v in self.sizes().items()]
        return "_".join(str(x).replace("-", "").replace(".", "") for x in parts)


class RevocationBlock(Block):
    kind = "revocation"
    shared = ("handle",)

    def handle_range(self):
        # revocation handles are random (ARF VCR_17), from 1 (0 is the start leaf of the indexed tree) to 2^handle_bits
        return 1, 2 ** self.p["handle_bits"]

    def assign_handles(self, world):
        import secrets
        low, high = self.handle_range()
        used = set()
        for wallet in world.wallets.values():
            while True:
                handle = low + secrets.randbelow(high - low)
                if handle not in used:
                    break
            used.add(handle)
            wallet.handle = handle

    def other_handles(self, world, count):
        # handles of other people's credentials (not the test wallets'), distinct
        import secrets
        low, high = self.handle_range()
        taken = {w.handle for w in world.wallets.values()}
        result = set()
        count = min(count, high - low - len(taken))
        while len(result) < count:
            handle = low + secrets.randbelow(high - low)
            if handle not in taken:
                result.add(handle)
        return sorted(result, key=lambda _: secrets.randbits(32))

    def revoked_wallets(self, world):
        return [w for w in world.wallets.values() if w.name == "revoked"]

    def revoked_cases(self, world, wallet):
        # every way the revoked wallet could try to pass, as (description, its own wallet input or None): its data of
        # the scheduled version and of the version before its revocation (py/negative.py: all must fail)
        raise NotImplementedError


def dedup(functions):
    # keep the first source of every function name, in order
    seen = {}
    for name, source in functions:
        if name not in seen:
            seen[name] = source
    return list(seen.values())


def call_args(block, v_name, own_name):
    # the arguments of check_<block>: the shared values, then v and own, but only if they are not () (Garble has no
    # () expression, so a check function has no parameter for an empty input)
    args = list(block.shared)
    if block.rp_type() != "()":
        args.append(v_name)
    if block.wallet_type() != "()":
        args.append(own_name)
    return ", ".join(args)


def wallet_parts(block):
    # the names in the standalone wallet input: the shared values and, if it isn't (), the block's own input
    return list(block.shared) + (["own"] if block.wallet_type() != "()" else [])


def standalone_source(block, curve):
    # one block alone as a whole Garble program: main(rp, wallet) with wallet = (shared values..., own input)
    types = shared_types(curve)
    header = (f"// Block {block.id} alone ({block.title}), written by py/blocks.py.\n"
              f"// Party 0 (relying party) inputs {block.rp_type()}, party 1 (wallet) inputs the shared values "
              f"({', '.join(block.shared) or 'none'}) and its own input.\n\n")
    parts = wallet_parts(block)
    part_types = [types[s] for s in block.shared] + ([block.wallet_type()] if "own" in parts else [])
    if len(parts) == 1:
        wallet_type, unpack = part_types[0], f"    let {parts[0]} = wallet;\n"
    else:
        wallet_type, unpack = "(" + ", ".join(part_types) + ")", f"    let ({', '.join(parts)}) = wallet;\n"
    main = (f"pub fn main(rp: {block.rp_type()}, wallet: {wallet_type}) -> bool {{\n"
            + unpack +
            f"    check_{block.id}({call_args(block, 'rp', 'own')})\n"
            f"}}\n")
    return header + block_body([block]) + "\n" + main


def block_body(blocks):
    # the helper functions and check functions of some blocks, every function once
    functions = []
    for block in blocks:
        functions += block.functions()
        check = block.check_fn()
        if check:
            functions.append(("check_" + block.id, check))
    return "\n".join(dedup(functions))


def wallet_tuple(block, world, wallet):
    # the wallet literal of a standalone block: (shared values..., own input)
    parts = [world.shared_literal(wallet, name) for name in block.shared]
    if block.wallet_type() != "()":
        parts.append(block.wallet_literal(world, wallet))
    return parts[0] if len(parts) == 1 else "(" + ", ".join(parts) + ")"


REGISTRY = {}

# in the order of the thesis: check 1, the two presentations (check 2), the device binding (check 3), the
# revocation variants (check 4)
BLOCK_MODULES = ["block_age", "block_direct", "block_batch", "block_device", "block_statuslist", "block_accumulator",
                 "block_validtree", "block_sparsetree", "block_indexedtree"]


# the block names of the command line and the tables that are another block with a parameter: the device binding of the
# direct solution signs the key binding JWT (py/block_device.py)
VARIANTS = {"device-kbjwt": ("device", {"device_message": "kbjwt"})}


def block_names():
    # all blocks, every variant after its block
    names = []
    for bid in REGISTRY:
        names += [bid] + [v for v, (base, _) in VARIANTS.items() if base == bid]
    return names


def variant(name, params):
    # a block name -> (block id, parameters)
    bid, extra = VARIANTS.get(name, (name, {}))
    return bid, {**params, **extra}


def register(cls):
    REGISTRY[cls.id] = cls
    return cls


def load_all():
    # import every block module (each registers its block)
    import importlib
    for module in BLOCK_MODULES:
        importlib.import_module(module)
