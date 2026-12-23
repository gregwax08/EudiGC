# The analytic count of the two ECDSA blocks (device binding, direct solution) for sizes that can't be compiled
# as a whole (P-256: ~100-250 million gates, more RAM than this machine has).
#
# Every ECDSA circuit of py/gen_ecdsa.py is a fixed sequence of a few functions, so its gates are
#     sum over the functions of (how often it is called) x (gates of one call)
# The gates of one call are measured by compiling each function alone at the real size (P-256): one checked point
# addition, one doubling, the scalar checks, ... The counts come from the same window layout the generator uses.
# The model is checked by compiling the whole block at toy sizes (toy32, toy48) and comparing (py/eudigc.py table); the
# difference is the structural sharing Garble finds across function calls.

import ec
import ecdsa_advice as adv
import gen_ecdsa
import runner
import credential as cred
from sha256 import sha_functions
from block_device import constants
from block_direct import direct_steps, ecdsa_steps, hash_bits_function


def program(gen, extra_functions, params_text, body, ret):
    funcs = "\n".join(src for _, src in extra_functions + gen.functions())
    return f"{funcs}\npub fn main(v: (), h: {params_text}) -> {ret} {{\n{body}\n}}\n"


def component_programs(curve, params):
    # name -> Garble program with exactly one use of the component (all outputs used, so nothing is pruned)
    gen = gen_ecdsa.Gen(curve)
    consts = constants(curve, params)
    ft, nb = gen.field_type(), gen.NB
    st = f"[bool; {nb}]"
    progs = {}
    add = gen.add_fn()
    progs["add"] = (gen, f"({ft}, {ft}, {ft}, {ft}, {gen.step_type()})",
                    f"    let (x1, y1, x2, y2, st) = h;\n    let (x3, y3, ok) = {add}(x1, y1, x2, y2, st);\n    ok", "bool")
    g2 = gen_ecdsa.Gen(curve)
    dbl = g2.dbl_fn()
    progs["dbl"] = (g2, f"({ft}, {ft}, {g2.step_type()})",
                    f"    let (x1, y1, st) = h;\n    let (x3, y3, ok) = {dbl}(x1, y1, st);\n    ok", "bool")
    g3 = gen_ecdsa.Gen(curve)
    sc = g3.scalars_fn()
    progs["scalars"] = (g3, f"({st}, {st}, {st}, {g3.scalar_type()})",
                        f"    let (z, r, s, sc) = h;\n    {sc}(z, r, s, sc)", "bool")
    g5 = gen_ecdsa.Gen(curve)
    fin = g5.final_fn()
    progs["final"] = (g5, f"({ft}, {st})", f"    let (x, r) = h;\n    {fin}(x, r)", "bool")
    g6 = gen_ecdsa.Gen(curve)
    wv = consts.wv
    sel = g6.select_fn(wv, consts.d_var)
    progs["select"] = (g6, f"([{g6.point_type()}; {2 ** wv - 1}], [bool; {wv}])",
                       f"    let (t, d) = h;\n    {sel}(t, d)", g6.point_type())
    # all comb lookups of G (one per window) in one program
    for label, tables in [("comb_g", consts.g_tables)]:
        g = gen_ecdsa.Gen(curve)
        wins = adv.windows(nb, consts.wf)
        calls, outs = [], []
        for j, (start, length) in enumerate(wins):
            fn = g.comb_fn(label[-1], j, tables[j], consts.wf)
            calls.append(f"    let p{j} = {fn}(d[{j}usize]);")
            outs.append(f"p{j}")
        progs[label] = (g, f"[[bool; {consts.wf}]; {len(wins)}]", "    let d = h;\n" + "\n".join(calls) + "\n    ["
                        + ", ".join(outs) + "]", f"[{g.point_type()}; {len(wins)}]")
    return progs


def credential_program(curve, params):
    # the direct solution's hashing of the credential: the disclosure, the signed document, ECDSA's z
    funcs = (sha_functions() + cred.helper_functions() + [cred.signed_document_function(curve)]
             + [hash_bits_function(curve.n_bits)])
    text = "\n".join(src for _, src in funcs)
    b = curve.bits
    date = "(u16, u8, u8)"
    return (f"{text}\npub fn main(v: (), h: ({date}, {date}, {date}, u32, [bool; {b}], [bool; {b}])) -> "
            f"[bool; {curve.n_bits}] {{\n"
            f"    let (birth, valid_from, valid_until, handle, dev_x, dev_y) = h;\n"
            f"    hash_bits_{curve.n_bits}(signed_document_digest_{b}(birth, valid_from, valid_until, handle, dev_x, "
            f"dev_y))\n}}\n")


def kbjwt_program(curve, params):
    # the key binding JWT of the direct solution's device binding: sd_hash, the message, ECDSA's z, the iat window
    import block_device
    from world import CLIENT_ID
    lid = len(CLIENT_ID)
    funcs = (sha_functions() + cred.helper_functions() + [cred.sd_hash_function(curve),
             block_device.kbjwt_function(curve, lid), hash_bits_function(curve.n_bits)])
    text = "\n".join(src for _, src in funcs)
    b, nb = curve.bits, curve.n_bits
    date = "(u16, u8, u8)"
    return (f"{text}\npub fn main(v: ([u8; {lid}], [u8; 16], u64, u64), h: ({date}, {date}, {date}, u32, [bool; {b}], "
            f"[bool; {b}], [bool; {nb}], [bool; {nb}], u64)) -> ([bool; {nb}], bool) {{\n"
            f"    let (client_id, nonce, window_start, window_end) = v;\n"
            f"    let (birth, valid_from, valid_until, handle, dev_x, dev_y, issuer_r, issuer_s, iat) = h;\n"
            f"    let sd = sd_hash_{b}(birth, valid_from, valid_until, handle, dev_x, dev_y, issuer_r, issuer_s);\n"
            f"    (hash_bits_{nb}(kbjwt_digest(iat, client_id, nonce, sd)), (window_start <= iat) & (iat <= window_end))\n"
            f"}}\n")


def shared_hashing_program(curve, params):
    # the direct solution hashes the signed document twice: for the issuer's signature (credential_program) and inside
    # sd_hash of the key binding JWT (kbjwt_program). In one circuit garble_lang builds the equal gates only once. This
    # program computes both from the same input wires, to measure how many gates the two blocks share
    import block_device
    from world import CLIENT_ID
    lid = len(CLIENT_ID)
    b, nb = curve.bits, curve.n_bits
    funcs = (sha_functions() + cred.helper_functions() + [cred.signed_document_function(curve),
             cred.sd_hash_function(curve), block_device.kbjwt_function(curve, lid), hash_bits_function(nb)])
    text = "\n".join(src for _, src in funcs)
    date = "(u16, u8, u8)"
    return (f"{text}\npub fn main(v: ([u8; {lid}], [u8; 16], u64, u64), h: ({date}, {date}, {date}, u32, [bool; {b}], "
            f"[bool; {b}], [bool; {nb}], [bool; {nb}], u64)) -> ([bool; {nb}], [bool; {nb}], bool) {{\n"
            f"    let (client_id, nonce, window_start, window_end) = v;\n"
            f"    let (birth, valid_from, valid_until, handle, dev_x, dev_y, issuer_r, issuer_s, iat) = h;\n"
            f"    let document = hash_bits_{nb}(signed_document_digest_{b}(birth, valid_from, valid_until, handle, dev_x, "
            f"dev_y));\n"
            f"    let sd = sd_hash_{b}(birth, valid_from, valid_until, handle, dev_x, dev_y, issuer_r, issuer_s);\n"
            f"    (document, hash_bits_{nb}(kbjwt_digest(iat, client_id, nonce, sd)), "
            f"(window_start <= iat) & (iat <= window_end))\n"
            f"}}\n")


_MEASURED = {}


def measure_components(curve, params, log=print):
    # compile every component alone (count only), once per process and size
    tag = f"{curve.name.replace('-', '').lower()}_wf{params['fixed_window']}_wv{params['var_window']}"
    if tag in _MEASURED:
        return _MEASURED[tag]
    results = {}
    progs = component_programs(curve, params)
    progs_src = {name: program(gen, [], ptxt, body, ret) for name, (gen, ptxt, body, ret) in progs.items()}
    progs_src["credential"] = credential_program(curve, params)
    progs_src["kbjwt"] = kbjwt_program(curve, params)
    progs_src["shared_hashing"] = shared_hashing_program(curve, params)
    for name, source in progs_src.items():
        data = runner.run_cached(f"component_{tag}_{name}", source)
        data["source_kb"] = len(source) // 1000
        results[name] = data
        log(f"    component {name:<12} {data['and']:>12,} AND {data['gates']:>13,} gates, compile {data['compile_s']:.1f} s, "
            f"peak {data['peak_mb'] or 0:,.0f} MB")
    _MEASURED[tag] = results
    return results


GATE_KEYS = ["and", "xor", "not", "gates"]


def combine(parts):
    # sum of count x component for the gate numbers
    total = {k: 0 for k in GATE_KEYS}
    for count, data in parts:
        for k in GATE_KEYS:
            total[k] += count * data[k]
    return total


def glue(n_oks):
    # combining n ok bits: n - 1 AND gates
    return {"and": n_oks - 1, "xor": 0, "not": 0, "gates": n_oks - 1}


def ecdsa_model(curve, params, comp):
    # one ECDSA verification (without hashing the message) with a public key that is an input of the circuit (the
    # device key, the issuer key): table k Q + D built in the circuit, doublings, comb tables of G (ecdsa_<curve>)
    counts = ecdsa_steps(curve, params)
    parts = [(counts["add"], comp["add"]), (counts["dbl"], comp["dbl"]), (counts["select"], comp["select"]),
             (1, comp["comb_g"]), (1, comp["scalars"]), (1, comp["final"])]
    oks = 1 + counts["add"] + counts["dbl"] + 1                     # scalars, every step, final
    total = combine(parts + [(1, glue(oks))])
    total["counts"] = counts
    total["terms"] = [(name, count, comp[name]["and"]) for (count, _), name in
                      zip(parts, ["add", "dbl", "select", "comb_g", "scalars", "final"])]
    total["terms"].append((f"combining the {oks} ok bits", 1, oks - 1))
    return total


def and_formula(model):
    # the AND gates of a model as a sum a reader can check by hand: count x AND gates of one component
    terms = [f"{count} x {gates:,} ({name})" if count != 1 else f"{gates:,} ({name})"
             for name, count, gates in model["terms"]]
    return " + ".join(terms) + f" = {model['and']:,}"


def device_model(curve, params, comp, message="minimal"):
    # check 3: the ECDSA verification; with the key binding JWT (direct solution) + its hashing and the iat window,
    # + 1 AND gate for "fresh & signature"
    model = ecdsa_model(curve, params, comp)
    if message == "minimal":
        return model
    total = combine([(1, model), (1, comp["kbjwt"]), (1, glue(2))])
    total["counts"] = {**model["counts"], "kbjwt": 1}
    total["terms"] = model["terms"] + [("kbjwt", 1, comp["kbjwt"]["and"]), ("fresh & signature", 1, 1)]
    return total


def direct_model(curve, params, comp):
    # check 2, direct solution: the ES256 verification with the issuer key as an input + the credential's hashes
    model = ecdsa_model(curve, params, comp)
    total = combine([(1, model), (1, comp["credential"])])
    total["counts"] = direct_steps(curve, params)
    total["terms"] = model["terms"] + [("credential", 1, comp["credential"]["and"])]
    return total


def direct_shared(comp):
    # the gates that the direct solution's check 2 and its device binding share in one circuit (the hashing of the
    # signed document, shared_hashing_program): the sum of the two blocks counts them twice
    return {k: comp["credential"][k] + comp["kbjwt"][k] - comp["shared_hashing"][k] for k in GATE_KEYS}


# the blocks whose model is checked against the whole block compiled at toy sizes: (label, block id, parameters)
VALIDATED = [("device", "device", {}), ("device (key binding JWT)", "device", {"device_message": "kbjwt"}),
             ("direct", "direct", {})]


def validate(curve_name, params, log=print):
    # the model next to the fully compiled blocks at a size that fits (toy curves): how good is the P-256 count?
    import config
    import execute
    rows = []
    for label, bid, extra in VALIDATED:
        p = config.resolve({**params, **extra, "curve": curve_name})
        curve = ec.get_curve(curve_name)
        comp = measure_components(curve, p, log)
        data = execute.run_block(bid, p, wallet_names=["valid"], count_only=True)
        model = (device_model(curve, p, comp, p.get("device_message", "minimal")) if bid == "device"
                 else direct_model(curve, p, comp))
        row = {"block": label, "curve": curve_name,
               "status": data["status"], "model_and": model["and"], "model_gates": model["gates"]}
        if data["status"] == "not run":
            rows.append(row)
            continue
        row.update({"compiled_and": data["and"], "compiled_gates": data["gates"],
                    "error_and": model["and"] / data["and"] - 1, "error_gates": model["gates"] / data["gates"] - 1})
        rows.append(row)
        log(f"    {label} at {curve_name}: compiled "
            f"{data['and']:,} AND, model {model['and']:,} ({row['error_and']:+.2%}); gates {data['gates']:,} vs "
            f"{model['gates']:,}")
    return rows


# --- the accumulator ---------------------------------------------------------------------------------------------------
# Its count at sizes that can't be compiled (3072 bits) is the gate count of the generated code
# (gen_accumulator.AccGen.model). Checked here against garble_lang: the whole block at small n, one round alone at
# larger n (the rounds are all the same function, the rest of the circuit is one comparison of n bits).
ACC_WHOLE = [(32, 16), (64, 16), (128, 16)]
ACC_ROUND = [256, 512, 1024]


def validate_accumulator(params, log=print):
    import execute
    import gen_accumulator
    rows = []
    for b, e in ACC_WHOLE:
        p = {**params, "rsa_bits": b, "e_bits": e}
        model = gen_accumulator.AccGen(b, e).model()
        data = execute.run_block("accumulator", p, wallet_names=["valid"], count_only=True)
        rows.append(accumulator_row(f"whole block, e = {e} bits ({e - 1} rounds)", b, data, model, log))
    for b in ACC_ROUND:
        gen = gen_accumulator.AccGen(b, 2)
        model = gen.model(gen.round_fn())
        ok, need, free = runner.fits(model["gates"], params["max_ram_share"],
                                     bytes_per_gate=runner.BYTES_PER_GATE_BIGNUM)
        if ok:
            data = runner.run_cached(f"accumulator_round_n{b}", gen.round_program())
            data["status"] = "counted"
        else:
            data = {"status": "not run", "reason": f"estimated {need:,.0f} MB RAM, only {free:,.0f} MB free"}
        rows.append(accumulator_row("one round", b, data, model, log))
    return rows


def accumulator_row(what, b, data, model, log):
    row = {"what": what, "n": b, "status": data["status"], "model_and": model["and"], "model_gates": model["gates"]}
    if data["status"] == "not run":
        row["reason"] = data.get("reason")
        log(f"    accumulator n = {b}, {what}: not run ({data.get('reason')})")
        return row
    row.update({"compiled_and": data["and"], "compiled_gates": data["gates"], "compile_s": data["compile_s"],
                "peak_mb": data.get("peak_mb"), "error_and": model["and"] / data["and"] - 1,
                "error_gates": model["gates"] / data["gates"] - 1})
    log(f"    accumulator n = {b}, {what}: compiled {data['and']:,} AND, model {model['and']:,} "
        f"({row['error_and']:+.2%}); gates {data['gates']:,} vs {model['gates']:,} ({row['error_gates']:+.2%})")
    return row
