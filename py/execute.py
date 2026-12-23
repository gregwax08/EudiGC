# Running circuits: prepare the world for some blocks, write the circuit, compile it (if it fits into the RAM),
# evaluate every wallet, compare with the Python reference, and collect the numbers.

import secrets
import time

import runner
from blocks import REGISTRY, wallet_tuple, standalone_source
from world import World

# the order of the blocks' setup: the presentation block signs the credentials (or puts them into the batch trees)
# after the revocation block gave out the handles, then the revocation block revokes, the device block signs
SETUP_ORDER = ["presentation", "revocation", "device", "age"]


def prepare(world, blocks):
    # the revocation block gives out the handles (a position, a random number or the prime e) first
    revocation = [b for b in blocks if b.kind == "revocation"]
    if revocation:
        revocation[0].assign_handles(world)
    else:
        for wallet in world.wallets.values():
            wallet.handle = secrets.randbelow(2 ** world.p["handle_bits"] - 1) + 1
    for block in sorted(blocks, key=lambda b: SETUP_ORDER.index(b.kind)):
        block.setup(world)


def measure(name, source, groups, expected, params, estimate=None, count_only=False):
    # compile + evaluate one circuit. groups = [(relying party literal, wallet literal)], expected = [True/False] per group.
    # Returns a dict with all numbers; "status" is "run", "counted" (count only) or "not run" (doesn't fit).
    result = {"name": name, "status": None, "time": time.strftime("%Y-%m-%d %H:%M:%S")}
    if estimate and estimate.get("gates"):
        ok, need, free = runner.fits(estimate["gates"], params["max_ram_share"], not count_only,
                                     estimate.get("bytes_per_gate"))
        result["estimate"] = estimate
        result["ram_estimate_mb"] = need
        result["ram_free_mb"] = free
        if not ok:
            result["status"] = "not run"
            result["reason"] = (f"estimated {need:,.0f} MB RAM for {estimate['gates']:,} gates, "
                                f"only {free:,.0f} MB free (limit {params['max_ram_share']:.0%} of free)")
            runner.stop_if_strict(f"{name}: {result['reason']}")
            return result
    data = runner.run_cached(name, source, [] if count_only else groups, garble=not count_only)
    result.update(data)
    result["status"] = "counted" if count_only else "run"
    result["rp_bits"] = data["input_bits"][0]
    result["wallet_bits"] = data["input_bits"][1] if len(data["input_bits"]) > 1 else 0
    result["gc_bytes_rule"] = runner.gc_bytes(data["and"], result["rp_bits"])
    if not count_only:
        plain, garbled = runner.results_of(data)
        result["results"] = plain
        result["expected"] = ["true" if e else "false" for e in expected]
        # the garbled evaluation must give every output bit of the plaintext one, with valid labels ("same")
        result["correct"] = (plain == result["expected"] and garbled == plain
                             and all(e["garble"]["same"] for e in data["evals"] if "garble" in e))
        tables = [e["garble"]["table_bytes"] for e in data["evals"] if "garble" in e]
        if tables:
            result["gc_bytes_measured"] = tables[0]
            result["gc_scheme"] = runner.GC_SCHEME
    return result


def not_run(block, params, estimate, reason):
    result = {"name": block.name_tag(), "status": "not run", "reason": reason, "estimate": estimate,
              "block": block.id, "sizes": block.sizes(), "time": time.strftime("%Y-%m-%d %H:%M:%S")}
    analytic = block.analytic()
    if analytic:
        result["analytic"] = analytic
    return result


def run_block(block_id, params, wallet_names=None, count_only=False):
    block = REGISTRY[block_id](params)
    # check the RAM first: for a circuit that won't be compiled, don't even build the inputs (an 80M-entry status
    # list as a Garble literal alone is ~560 MB)
    estimate = block.estimate()
    if estimate and estimate.get("gates"):
        ok, need, free = runner.fits(estimate["gates"], params["max_ram_share"], not count_only,
                                     estimate.get("bytes_per_gate"))
        if not ok:
            result = not_run(block, params, estimate, f"estimated {need:,.0f} MB RAM for {estimate['gates']:,} gates, "
                                                      f"only {free:,.0f} MB free (limit {params['max_ram_share']:.0%})")
            runner.stop_if_strict(f"block {block_id}: {result['reason']}")
            return result
    world = World(params, names=wallet_names)
    prepare(world, [block])
    source = standalone_source(block, world.curve)
    names = list(world.wallets)
    groups = [(block.rp_literal(world), wallet_tuple(block, world, world.wallets[n])) for n in names]
    expected = [block.expected(world, world.wallets[n]) for n in names]
    result = measure(block.name_tag(), source, groups, expected, params, block.estimate(), count_only)
    result["block"] = block_id
    result["wallets"] = names
    result["sizes"] = block.sizes()
    if result["status"] == "not run" or count_only:
        analytic = block.analytic()
        if analytic:
            result["analytic"] = analytic
    return result
