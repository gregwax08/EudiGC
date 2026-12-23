# The whole protocol (thesis 7.1): the four checks in ONE circuit, check 1 (age), check 2 (presentation: direct or
# batch), check 3 (device), check 4 (revocation). main gets all relying party inputs and all wallet inputs; the
# credential's values (the shared values of py/blocks.py) go into every check from the same input wires, and the
# output is the AND of all checks. The relying party learns only this one bit. (garble_lang puts 161 bits of its own
# in front of it for runtime errors; here they are constants, the same for every input, so they reveal nothing.)
# (One block alone: py/eudigc.py block <name>.)

import time

import execute
import report
import runner
from blocks import REGISTRY, SHARED_ORDER, block_body, call_args, load_all, shared_types
from world import WALLET_NAMES, World

load_all()


# The final protocol (7.1) uses batch issuance with one of the three tree shapes (validtree, sparsetree, indexedtree);
# the direct solution, the status list and the accumulator are combined in the same way for the comparison (5.1, 6.5).


def config_blocks(presentation, revocation, params, with_device=True):
    # the four checks of 7.1; with the direct solution the device signs the key binding JWT (5.1.2), else the minimal
    # message (5.2.2). with_device = False: without check 3, the only check of the final protocol that doesn't fit into
    # the RAM at P-256
    device = {**params, "device_message": "kbjwt" if presentation == "direct" else "minimal"}
    blocks = [REGISTRY["age"](params), REGISTRY[presentation](params), REGISTRY[revocation](params)]
    return blocks + [REGISTRY["device"](device)] if with_device else blocks


def shared_names(blocks):
    # the shared values the blocks of a configuration read, in SHARED_ORDER
    return [s for s in SHARED_ORDER if any(s in b.shared for b in blocks)]


def combined_source(blocks, curve):
    # garble_lang 0.6.1 has no () expression and can't read () inside an input tuple, so a block without a relying party
    # or wallet input has no place in the input tuples and no parameter for it (blocks.call_args)
    types = shared_types(curve)
    shared = shared_names(blocks)
    shared_type = "(" + ", ".join(types[s] for s in shared) + ")"
    v_blocks = [b for b in blocks if b.rp_type() != "()"]
    h_blocks = [b for b in blocks if b.wallet_type() != "()"]
    v_type = "(" + ", ".join(b.rp_type() for b in v_blocks) + ")"
    h_type = "(" + ", ".join([shared_type] + [b.wallet_type() for b in h_blocks]) + ")"
    v_names = [f"rp_{b.id}" for b in v_blocks]
    h_names = [f"own_{b.id}" for b in h_blocks]
    checks = []
    for block in blocks:
        args = call_args(block, f"rp_{block.id}", f"own_{block.id}")
        checks.append((f"ok_{block.id}", f"check_{block.id}({args})"))
    header = ("// The checks of the protocol in ONE circuit, written by py/protocol.py:\n"
              f"// {' & '.join(b.id for b in blocks)}.\n"
              "// Party 0 (relying party) inputs one value per block, party 1 (wallet) the shared values (the credential)\n"
              "// once, then one value per block. Every block gets the same shared wires.\n\n")
    main = (f"pub fn main(rp: {v_type}, wallet: {h_type}) -> bool {{\n"
            f"    let ({', '.join(v_names)}) = rp;\n"
            f"    let (shared, {', '.join(h_names)}) = wallet;\n"
            f"    let ({', '.join(shared)}) = shared;\n"
            + "".join(f"    let {ok} = {call};\n" for ok, call in checks)
            + f"    {' & '.join(ok for ok, _ in checks)}\n"
            f"}}\n")
    return header + block_body(blocks) + "\n" + main


def combined_literals(blocks, world, wallet):
    shared = "(" + ", ".join(world.shared_literal(wallet, s) for s in shared_names(blocks)) + ")"
    rp = "(" + ", ".join(b.rp_literal(world) for b in blocks if b.rp_type() != "()") + ")"
    own = ", ".join(b.wallet_literal(world, wallet) for b in blocks if b.wallet_type() != "()")
    return rp, f"({shared}, {own})"


def estimate_sum(blocks):
    # the combined circuit: the sum of the blocks' estimates, their RAM per gate weighted by their gates
    total = {"and": 0, "gates": 0}
    memory = 0
    for block in blocks:
        est = block.estimate()
        total["and"] += est["and"]
        total["gates"] += est["gates"]
        memory += est["gates"] * est.get("bytes_per_gate", runner.BYTES_PER_GATE)
    total["bytes_per_gate"] = memory / total["gates"]
    return total


def run_config(presentation, revocation, params, wallet_names=None, count_only=False, verbose=False, with_device=True):
    start = time.time()
    blocks = config_blocks(presentation, revocation, params, with_device)
    name = f"{presentation}+{revocation}"
    if verbose:
        what = "the whole protocol" if with_device else "one circuit without device binding:"
        print(f"== {what} {name}, {params['preset']} sizes ==", flush=True)
    # what doesn't fit into the RAM is not built at all (inputs of an 80M status list, P-256 traces, ...)
    est = estimate_sum(blocks)
    ok, need, free = runner.fits(est["gates"], params["max_ram_share"], not count_only,
                                 est.get("bytes_per_gate"))
    if not ok:
        reason = f"estimated {need:,.0f} MB RAM for ~{est['gates']:,} gates, {free:,.0f} MB free"
        runner.stop_if_strict(f"{name}: {reason}")
        result = {"config": name, "presentation": presentation, "revocation": revocation, "preset": params["preset"],
                  "status": "not run", "reason": reason, "estimate": est, "sizes": {b.id: b.sizes() for b in blocks}}
        if verbose:
            print(f"  NOT RUN: {reason}")
        return result
    world = World(params, names=wallet_names or WALLET_NAMES)
    execute.prepare(world, blocks)
    names = list(world.wallets)
    expected = {n: all(b.expected(world, world.wallets[n]) for b in blocks) for n in names}
    result = {"config": name, "presentation": presentation, "revocation": revocation, "preset": params["preset"],
              "wallets": names, "expected": [str(expected[n]).lower() for n in names],
              "sizes": {b.id: b.sizes() for b in blocks}}
    source = combined_source(blocks, world.curve)
    groups = [combined_literals(blocks, world, world.wallets[n]) for n in names]
    file_name = f"combined_{params['preset']}_{presentation}_{revocation}" + ("" if with_device else "_nodevice")
    circuit = execute.measure(file_name, source, groups, [expected[n] for n in names], params, est, count_only)
    circuit["tag"] = "_".join(b.name_tag() for b in blocks)
    result["circuit"] = circuit
    result["status"] = circuit["status"]
    if circuit["status"] == "run":
        result["results"] = circuit["results"]
        result["correct"] = circuit["correct"]
    if verbose:
        print(report.show_result(circuit, names))
    result["wall_s"] = time.time() - start
    return result


def tests(params):
    # every presentation x revocation: valid and exactly_18 pass (with batch also stale_iat, see below), every other
    # test wallet fails
    import config
    for presentation in config.PRESENTATIONS:
        for revocation in config.REVOCATIONS:
            name = f"protocol {presentation}+{revocation}"
            try:
                result = run_config(presentation, revocation, params)
            except runner.NotRun as e:
                yield None, name, str(e)
                continue
            except Exception as e:
                yield False, name, f"{type(e).__name__}: {e}"
                continue
            got = dict(zip(result["wallets"], result.get("results", [])))
            problems = []
            if not result.get("correct"):
                problems.append("circuit differs from Python")
            # stale_iat only fails where the device signs a key binding JWT (it has an iat), i.e. with "direct"
            must_pass = ["valid", "exactly_18"] + (["stale_iat"] if presentation != "direct" else [])
            for n in must_pass:
                if got.get(n) != "true":
                    problems.append(f"{n} must pass, got {got.get(n)}")
            for n in [n for n in result["wallets"] if n not in must_pass]:
                if got.get(n) != "false":
                    problems.append(f"{n} must be rejected, got {got.get(n)}")
            runner.save_raw(f"test_protocol_{presentation}_{revocation}_{params['preset']}", result)
            yield not problems, f"{name}: {result['circuit']['and']:,} AND", "; ".join(problems) or ", ".join(
                f"{n}={r}" for n, r in got.items())
