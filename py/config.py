# Configuration: eudigc.toml -> one dict of parameters. Sizes that the file doesn't set are derived from the number of
# credentials and the revoked share, the same way for every block.

import math
import os
import tomllib

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_FILE = os.path.join(PROJECT_ROOT, "eudigc.toml")
GENERATED = os.path.join(PROJECT_ROOT, "generated")
RESULTS = os.path.join(PROJECT_ROOT, "results")
RAW = os.path.join(RESULTS, "raw")
RUNNER = os.path.join(PROJECT_ROOT, "target", "release", "eudi-gc" + (".exe" if os.name == "nt" else ""))
GARBLE_DIR = os.path.join(PROJECT_ROOT, "garble")

# the blocks of the whole protocol: one presentation, one revocation (+ age and device binding)
PRESENTATIONS = ["direct", "batch"]
REVOCATIONS = ["statuslist", "accumulator", "validtree", "sparsetree", "indexedtree"]

# Primes between 2^31 and 2^32 (only 98.2 million exist, so 100
# million credentials need 33-bit primes for the accumulator)
PRIMES_32_BIT = 98_182_656

# the sizes eudigc.toml may leave out ("auto" = derived in resolve() or by the block)
DEFAULTS = {"fixed_window": 4,              # comb window of the fixed base G (ECDSA)
            "var_window": 4,                # window of the variable base (device key, issuer key)
            "statuslist_size": "auto",      # = credentials
            "validtree_depth": "auto",      # ceil(log2(credentials))
            "indexedtree_depth": "auto",    # ceil(log2(revoked + 1))
            "sparsetree_depth": "auto",     # = handle_bits
            "batch_depth": "auto",          # the depth with the fewest AND gates (py/block_batch.py)
            "batch_roots": "auto",          # ceil(credentials / 2^batch_depth)
            "e_bits": "auto"}               # 32 bits up to 98 million credentials, then 33


def load_file():
    with open(CONFIG_FILE, "rb") as f:
        return tomllib.load(f)


def default_choice():
    # the default presentation and revocation of `run`
    return dict(load_file()["default"])


def params_for(preset="fast"):
    # all parameters of [fast] or [real], with the derived sizes
    data = load_file()
    params = {**DEFAULTS, **data[preset], **data["machine"], "preset": preset}
    unknown = set(data[preset]) - set(DEFAULTS) - {"credentials", "revoked_share", "curve", "handle_bits", "rsa_bits"}
    if unknown:
        raise SystemExit(f"eudigc.toml: unknown names in [{preset}]: {', '.join(sorted(unknown))}")
    return resolve(params)


def resolve(params):
    p = dict(params)
    n = int(p["credentials"])
    if n < 100:
        raise SystemExit("eudigc.toml: at least 100 credentials, the test wallets need some of them")
    if not 0 <= float(p["revoked_share"]) < 1:
        raise SystemExit("eudigc.toml: revoked_share is a share between 0 and 1, e.g. 0.01 for 1 %")
    if not 1 <= int(p["handle_bits"]) <= 32:
        raise SystemExit("eudigc.toml: handle_bits must be 1 to 32 (the handle in the credential has 4 bytes)")
    if n > 2 ** int(p["handle_bits"]) - 2:
        raise SystemExit(f"eudigc.toml: {n:,} credentials need more than {p['handle_bits']}-bit revocation handles")
    p["credentials"] = n
    p["revoked"] = round(n * float(p["revoked_share"]))
    p["valid"] = n - p["revoked"]
    if p["statuslist_size"] == "auto":
        p["statuslist_size"] = n
    if p["validtree_depth"] == "auto":
        # one leaf for every credential (6.4.4: revoked leaves stay, overwritten with a constant)
        p["validtree_depth"] = max(1, math.ceil(math.log2(max(n, 2))))
    if p["indexedtree_depth"] == "auto":
        # the start leaf (0, END) plus one leaf per revoked handle (py/block_indexedtree.py)
        p["indexedtree_depth"] = max(1, math.ceil(math.log2(p["revoked"] + 1)))
    if p["sparsetree_depth"] == "auto":
        p["sparsetree_depth"] = int(p["handle_bits"])
    if p["e_bits"] == "auto":
        p["e_bits"] = 32 if n <= PRIMES_32_BIT else 33
    for key in ["fixed_window", "var_window", "handle_bits", "rsa_bits", "e_bits", "statuslist_size",
                "validtree_depth", "indexedtree_depth", "sparsetree_depth"]:
        p[key] = int(p[key])
    return p


def scenario_name(params):
    # e.g. "80M_1pct", for file names; "12,345" credentials stay 12345
    n = params["credentials"]
    size = f"{n // 1_000_000}M" if n % 1_000_000 == 0 else str(n)
    return f"{size}_{float(params['revoked_share']) * 100:g}pct"


def scenario_text(params):
    return f"{params['credentials']:,} credentials, {float(params['revoked_share']) * 100:g} % revoked"
