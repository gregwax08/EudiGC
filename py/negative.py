# Tests that need more than a test wallet:
#   1. tampered advice: a wallet with a VALID signature changes one advice value (a slope, a point, a quotient, u1, the
#      result point) - the circuit must reject every change, otherwise the equations don't pin the values down
#   2. the range check x < p at its edges (a non-canonical x + p could hide x1 == x2 from the addition check)
#   3. the four checks of 7.1 in the whole protocol, positive and negative; mix and match (values of two credentials in
#      one presentation); a revoked credential in every revocation variant with its old and its current data; edge
#      cases (29 February, positions outside the status list / sparse tree, the bounds of the indexed tree's gap and of
#      the iat window, a point addition with x1 == x2)
#   4. the issuer key as an input of the relying party: ONE compiled circuit verifies the signatures of two issuers, and
#      a credential passes only with the key of the issuer that signed it
#   5. model checks at small sizes: the batch depth model, the status list formula, the sum rule for configurations
#   6. the root signatures of batch issuance, checked by the relying party outside the circuit

import copy
import datetime as dt

import ec
import execute
import lit
import runner
from blocks import REGISTRY, load_all, standalone_source, wallet_tuple
from gen_ecdsa import Fn
from world import World

load_all()


def tamper_cases(trace, curve, variable):
    # (name, changed trace) pairs; every change must make the circuit say false
    cases = []

    def changed(name, change):
        t = copy.deepcopy(trace)
        change(t)
        cases.append((name, t))

    steps = trace["windows"][1] if variable else trace["comb"]
    k = min(1, len(steps) - 1)

    def bump_lam(t):
        s = (t["windows"][1] if variable else t["comb"])[k]
        s.lam = (s.lam + 1) % curve.p

    def bump_x3(t):
        s = (t["windows"][1] if variable else t["comb"])[k]
        s.x3 = (s.x3 + 1) % curve.p

    def bump_q(t):
        s = (t["windows"][1] if variable else t["comb"])[k]
        s.q = (s.q[0] + 1, s.q[1], s.q[2])

    def bump_u1(t):
        t["scalar"]["u1"] = (t["scalar"]["u1"] + 1) % curve.n

    def bump_w(t):
        t["scalar"]["w"] = (t["scalar"]["w"] + 1) % curve.n

    def bump_last(t):
        s = (t["final"] if variable else t["comb"])[-1]
        s.y3 = (s.y3 + 1) % curve.p

    changed("slope + 1 in a step", bump_lam)
    changed("x3 + 1 in a step", bump_x3)
    changed("quotient + 1 in a step", bump_q)
    changed("u1 + 1", bump_u1)
    changed("w = s^-1 + 1", bump_w)
    changed("y of the result point + 1", bump_last)
    return cases


def tamper_test(block_id, params):
    # variable = a scalar multiplication with a variable base (the device key, or the issuer key as an input of the
    # relying party)
    block = REGISTRY[block_id](params)
    world = World(params, names=["valid"])
    execute.prepare(world, [block])
    wallet = world.wallets["valid"]
    trace = block.trace(world, wallet)
    variable = "windows" in trace
    cases = [("honest (must pass)", trace)] + tamper_cases(trace, world.curve, variable)
    shared = [world.shared_literal(wallet, s) for s in block.shared]
    groups = [(block.rp_literal(world), "(" + ", ".join(shared + [block.literal_from_trace(world, wallet, t)]) + ")")
              for _, t in cases]
    path = runner.write_generated(f"tamper_{block.name_tag()}.garble.rs", standalone_source(block, world.curve))
    data = runner.run(path, groups)
    results = [e["result"] for e in data["evals"]]
    for (name, _), result in zip(cases, results):
        must = "true" if name.startswith("honest") else "false"
        yield result == must, f"{block_id}: {name}", f"circuit = {result}"


def issuer_key_test(params):
    # the issuer key is an input of the relying party: two issuers sign; the SAME compiled circuit gets each issuer's
    # key from the relying party. Wallet "valid" has a signature of the first issuer, "exactly_18" one of the second;
    # each must pass exactly with the key of its own issuer (its advice is computed for that key, the wallet knows who
    # signed its credential)
    import credential as cred
    from block_direct import issuer_key
    p = params
    block = REGISTRY["direct"](p)
    world = World(p, names=["valid", "exactly_18"])
    execute.prepare(world, [block])
    curve = world.curve
    first, second = block.key, issuer_key(curve, b" second issuer")
    signer = {"valid": first, "exactly_18": second}
    wallet = world.wallets["exactly_18"]
    wallet.data["issuer_sig"] = ec.sign(curve, second[0],
                                        ec.hash_to_z(curve, cred.signed_document(wallet.credential(), curve)))
    groups, want, names = [], [], []
    for key_name, key in [("first issuer's key", first), ("second issuer's key", second)]:
        for name, h in world.wallets.items():
            r, s = h.data["issuer_sig"]
            own = block.sig.literal(block.sig.trace(block.z_shown(world, h), r, s, signer[name][1]))
            shared = [world.shared_literal(h, s) for s in block.shared]
            groups.append((block.sig.key_literal(key[1]), "(" + ", ".join(shared + [own]) + ")"))
            want.append("true" if signer[name] == key else "false")
            names.append(f"{name} (signed by the {'first' if signer[name] == first else 'second'} issuer) with the "
                         f"{key_name}")
    path = runner.write_generated(f"issuer_key_{block.name_tag()}.garble.rs", standalone_source(block, curve))
    data = runner.run(path, groups)
    for name, must, e in zip(names, want, data["evals"]):
        yield e["result"] == must, f"direct, issuer key as relying party input, one circuit: {name}", \
            f"circuit = {e['result']}, must be {must}"


def range_check_test(params):
    curve = ec.get_curve(params["curve"])
    b = curve.bits
    f = Fn("lt", [("x", f"[bool; {b}]")], "bool")
    source = f.source(f.less_than_const(f.unpack("x", b), curve.p))
    source += f"\npub fn main(v: (), x: [bool; {b}]) -> bool {{\n    lt(x)\n}}\n"
    values = [0, curve.p - 1, curve.p, curve.p + 1, 2 ** b - 1]
    path = runner.write_generated("range_check.garble.rs", source)
    data = runner.run(path, [("()", lit.bits(v, b)) for v in values])
    got = [e["result"] for e in data["evals"]]
    want = ["true" if v < curve.p else "false" for v in values]
    yield got == want, f"range check x < p at 0, p-1, p, p+1, 2^{b}-1", f"circuit {got}"


def fake(base, changes=None, data=None):
    # a copy of a wallet that shows other credential values (changes) or other block data (data)
    f = copy.copy(base)
    f.shown_changes = {**base.shown_changes, **(changes or {})}
    f.data = {**base.data, **(data or {})}
    return f


# --- the four checks of 7.1 in the whole protocol ---------------------------------------------------------------------

CHECKS = [("check 1 (date of birth + 18 <= today, validity period)", ["minor", "almost_18", "expired", "not_yet_valid"]),
          ("check 2 (the credential is issued: signature or path)", ["forged", "forged_sig"]),
          ("check 3 (device signature on this session's message)", ["wrong_key", "replay", "wrong_client"]),
          ("check 4 (not revoked)", ["revoked"])]


def checks_test(params):
    # every check of 7.1 positive (valid and exactly_18 pass) and negative (its wallets are rejected), in the final
    # protocol (batch + indexed tree) and with the direct solution
    import protocol
    for presentation, revocation in [("batch", "indexedtree"), ("direct", "indexedtree")]:
        result = protocol.run_config(presentation, revocation, params)
        got = dict(zip(result["wallets"], result.get("results", [])))
        positive = got.get("valid") == "true" and got.get("exactly_18") == "true"
        for i, (label, negatives) in enumerate(CHECKS):
            if i == 2 and presentation == "direct":
                negatives = negatives + ["stale_iat"]
            ok = positive and result.get("correct") and all(got.get(n) == "false" for n in negatives)
            yield ok, (f"{label}, {presentation}+{revocation}: valid and exactly_18 pass, "
                       f"{', '.join(negatives)} rejected"), ", ".join(f"{n}={got.get(n)}" for n in negatives)


# --- mix and match: values of two credentials in one presentation -----------------------------------------------------

def mix_and_match_test(params):
    # 7.1: "All four checks read the credential from the same input wires". A wallet that combines values of two
    # credentials must fail: every check passes for its own credential, but check 2 binds them together
    import protocol
    for presentation in ["batch", "direct"]:
        blocks = protocol.config_blocks(presentation, "indexedtree", params)
        world = World(params, names=["valid", "minor", "revoked"])
        execute.prepare(world, blocks)
        valid, minor, revoked = (world.wallets[n] for n in ("valid", "minor", "revoked"))
        device = blocks[3]
        attacker = ec.keygen(world.curve)
        # a device key the wallet controls: it signs this session's message with it
        own_key = fake(valid, {"device_key": attacker[1]})
        own_key.data["device_sig"] = ec.sign(world.curve, attacker[0], ec.hash_to_z(
            world.curve, device.message_of(world, own_key, world.client_id, world.nonce)))
        cases = [("honest valid credential (must pass)", valid, "true"),
                 ("a minor with the date of birth of another credential", fake(minor, {"birth": valid.birth}), "false"),
                 ("a minor with the device key and device signature of another credential",
                  fake(minor, {"device_key": valid.device_key[1]}, {"device_sig": valid.data["device_sig"]}), "false"),
                 ("a credential that extends its own validity period",
                  fake(valid, {"valid_until": valid.valid_until + dt.timedelta(days=5 * 365)}), "false"),
                 ("a revoked credential with the handle and revocation data of a valid one",
                  fake(revoked, {"handle": valid.handle}, {"indexedtree": valid.data["indexedtree"]}), "false"),
                 ("a revoked credential with the revocation data of a valid one",
                  fake(revoked, data={"indexedtree": valid.data["indexedtree"]}), "false"),
                 ("a device key the wallet controls, the device signature made with it", own_key, "false")]
        if presentation == "batch":
            index, path = valid.data["batch"]
            cases += [("a minor with the leaf index and authentication path of another credential",
                       fake(minor, data={"batch": valid.data["batch"]}), "false"),
                      ("the authentication path with one direction bit of the leaf index flipped",
                       fake(valid, data={"batch": (index ^ 1, path)}), "false")]
        else:
            cases += [("a minor with the issuer signature of another credential",
                       fake(minor, data={"issuer_sig": valid.data["issuer_sig"]}), "false")]
        source = protocol.combined_source(blocks, world.curve)
        path = runner.write_generated(f"mix_{presentation}.garble.rs", source)
        data = runner.run(path, [protocol.combined_literals(blocks, world, w) for _, w, _ in cases])
        for (name, _, must), e in zip(cases, data["evals"]):
            yield e["result"] == must, f"mix and match, {presentation}+indexedtree: {name}", f"circuit = {e['result']}"
        # the own device key passes the device check alone: only check 2 (the same credential) stops it
        source = standalone_source(device, world.curve)
        path = runner.write_generated(f"mix_device_{presentation}.garble.rs", source)
        alone = runner.run(path, [(device.rp_literal(world), wallet_tuple(device, world, own_key))])["evals"][0]["result"]
        yield alone == "true", (f"mix and match, {presentation}: the device key the wallet controls passes the device "
                                f"block alone ({device.message} message), so the binding comes from check 2"), \
            f"circuit = {alone}"


# --- a revoked credential fails in every revocation variant ------------------------------------------------------------

def revoked_test(params):
    # every revocation variant (check 4), alone: the valid wallet passes, the revoked one fails with its data of the
    # scheduled version and with its data from before its revocation (block.revoked_cases)
    import config
    for rid in config.REVOCATIONS:
        block = REGISTRY[rid](params)
        world = World(params, names=["valid", "revoked"])
        execute.prepare(world, [block])
        revoked = world.wallets["revoked"]
        handle = world.shared_literal(revoked, "handle")
        cases = [("valid (must pass)", wallet_tuple(block, world, world.wallets["valid"]), "true")]
        for name, own in block.revoked_cases(world, revoked):
            cases.append((name, handle if own is None else f"({handle}, {own})", "false"))
        path = runner.write_generated(f"revoked_{block.name_tag()}.garble.rs", standalone_source(block, world.curve))
        data = runner.run(path, [(block.rp_literal(world), w) for _, w, _ in cases])
        for (name, _, must), e in zip(cases, data["evals"]):
            yield e["result"] == must, f"revoked credential, {rid}: {name}", f"circuit = {e['result']}"


# --- edge cases -----------------------------------------------------------------------------------------------------

def run_cases(block, world, name, cases):
    # cases: (description, wallet, "true"/"false"), one compile of the block alone
    path = runner.write_generated(f"edge_{name}.garble.rs", standalone_source(block, world.curve))
    data = runner.run(path, [(block.rp_literal(world), wallet_tuple(block, world, w)) for _, w, _ in cases])
    for (desc, _, must), e in zip(cases, data["evals"]):
        yield e["result"] == must, f"{block.id}: {desc}", f"circuit = {e['result']}"


def age_dates_test(params):
    # check 1 on fixed dates around 29 February (the answers below are worked out by hand, not by the Python
    # reference): someone born on 29 February is 18 from 1 March on in a year without 29 February
    block = REGISTRY["age"](params)
    cases = [("2026-02-28", "2008-02-29", "false"), ("2026-03-01", "2008-02-29", "true"),
             ("2028-02-29", "2010-02-28", "true"), ("2028-02-29", "2010-03-01", "false"),
             ("2027-12-31", "2010-01-01", "false"), ("2028-01-01", "2010-01-01", "true")]
    groups = []
    for today, birth, _ in cases:
        world = World(params, names=["valid"], today=dt.date.fromisoformat(today))
        execute.prepare(world, [block])
        w = fake(world.wallets["valid"], {"birth": dt.date.fromisoformat(birth)})
        groups.append((block.rp_literal(world), wallet_tuple(block, world, w)))
    path = runner.write_generated("edge_age.garble.rs", standalone_source(block, world.curve))
    data = runner.run(path, groups)
    for (today, birth, must), e in zip(cases, data["evals"]):
        yield e["result"] == must, (f"age: born {birth}, today {today}: "
                                    f"{'18' if must == 'true' else 'not yet 18'}"), f"circuit = {e['result']}"


def position_edges_test(params):
    # the status list and the sparse tree reject a position outside the list / tree; the indexed tree accepts every
    # handle strictly inside the gap of a low leaf and nothing on its bounds
    world = World(params, names=["valid"])
    block = REGISTRY["statuslist"](params)
    execute.prepare(world, [block])
    valid = world.wallets["valid"]
    n = block.size
    k = (n - 1).bit_length()
    world.status_list[n - 1] = 0
    yield from run_cases(block, world, "statuslist", [
        ("the last position n - 1 (not revoked) passes", fake(valid, {"handle": n - 1}), "true"),
        (f"position n = {n} (padding, outside the list) is rejected", fake(valid, {"handle": n}), "false"),
        (f"position 2^k = {2 ** k} (outside the tree) is rejected", fake(valid, {"handle": 2 ** k}), "false")])
    world = World(params, names=["valid"])
    block = REGISTRY["sparsetree"](params)
    execute.prepare(world, [block])
    valid = world.wallets["valid"]
    yield from run_cases(block, world, "sparsetree", [
        ("its own handle passes", valid, "true"),
        (f"handle + 2^depth (the same leaf modulo 2^{block.depth}, outside the tree) is rejected",
         fake(valid, {"handle": valid.handle + 2 ** block.depth}), "false")])
    world = World(params, names=["valid"])
    block = REGISTRY["indexedtree"](params)
    execute.prepare(world, [block])
    valid = world.wallets["valid"]
    (v, nxt), _, _ = valid.data["indexedtree"]
    yield from run_cases(block, world, "indexedtree", [
        (f"handle v + 1 = {v + 1} in the gap of the low leaf ({v}, {nxt}) passes", fake(valid, {"handle": v + 1}),
         "true"),
        (f"handle next - 1 = {nxt - 1} passes", fake(valid, {"handle": nxt - 1}), "true"),
        (f"handle v = {v} (revoked) is rejected", fake(valid, {"handle": v}), "false"),
        (f"handle next = {nxt} (revoked) is rejected", fake(valid, {"handle": nxt}), "false")])


def iat_window_test(params):
    # the key binding JWT (direct solution): iat on the bounds of the relying party's window passes, outside it
    # fails, and an iat input that the device didn't sign fails
    p = {**params, "device_message": "kbjwt"}
    block = REGISTRY["device"](p)
    world = World(p, names=["valid"])
    execute.prepare(world, [block])
    valid = world.wallets["valid"]
    start, end = world.iat_window

    def signed(iat):
        w = fake(valid, data={"iat": iat})
        w.data["device_sig"] = ec.sign(world.curve, w.signing_key[0], ec.hash_to_z(
            world.curve, block.message_of(world, w, world.client_id, world.nonce)))
        return w
    yield from run_cases(block, world, "device_kbjwt", [
        ("iat = window start passes", signed(start), "true"), ("iat = window end passes", signed(end), "true"),
        ("iat = window end + 1 is rejected", signed(end + 1), "false"),
        ("iat = window start - 1 is rejected", signed(start - 1), "false"),
        ("an iat in the window that the device didn't sign is rejected",
         fake(signed(start), data={"iat": end}), "false")])


def equal_x_test(params):
    # a point addition P1 + P2 with x1 == x2: then the three equations hold for ANY slope (lam (x2 - x1) = y2 - y1 is
    # 0 = 0), so a wallet could claim any point; only the check x1 != x2 rejects it
    import ecdsa_advice as adv
    import gen_ecdsa
    curve = ec.get_curve(params["curve"])
    gen = gen_ecdsa.Gen(curve)
    add = gen.add_fn()
    point = ec.mul(curve, 7, curve.g)
    lam = 12345 % curve.p
    x3 = (lam * lam - 2 * point[0]) % curve.p
    y3 = (lam * (point[0] - x3) - point[1]) % curve.p
    values = adv.step_values(point, point, lam, (x3, y3))
    qs = tuple(adv.quotient(i, values, curve.p, gen.lay.step_qw) for i in adv.point_add_identities())
    holds = all(adv.evaluate(i, values, curve.p) % curve.p == 0 for i in adv.point_add_identities())
    step = adv.Step(lam, x3, y3, qs)
    ft = gen.field_type()
    source = "\n".join(src for _, src in gen.functions()) + (
        f"\npub fn main(v: (), h: ({ft}, {ft}, {gen.step_type()})) -> bool {{\n"
        f"    let (x, y, st) = h;\n    let (x3, y3, ok) = {add}(x, y, x, y, st);\n    ok\n}}\n")
    path = runner.write_generated("edge_equal_x.garble.rs", source)
    literal = f"({lit.bits(point[0], curve.bits)}, {lit.bits(point[1], curve.bits)}, {gen_ecdsa.step_literal(gen.lay, step)})"
    got = runner.run(path, [("()", literal)])["evals"][0]["result"]
    yield holds and got == "false", "point addition with x1 == x2 (any slope fits the equations) is rejected", \
        f"equations hold: {holds}, circuit = {got}"


def accumulator_tamper_test(params):
    # a wallet with a valid witness changes one advice value of a round, or w; every change must
    # be rejected. The last case keeps both equations true (t + n instead of t, q1 - 1, q2 + m): only the range check
    # t < n can reject it
    import gen_accumulator as gacc
    block = REGISTRY["accumulator"](params)
    world = World(params, names=["valid"])
    execute.prepare(world, [block])
    wallet = world.wallets["valid"]
    n, _ = world.accumulator
    w = wallet.data["accumulator"]
    e = block.prime_of(wallet.handle)
    rounds, _ = block.trace(world, wallet)
    b = block.n_bits
    cases = [("honest (must pass)", w, rounds)]
    k = min(1, len(rounds) - 1)
    for i, name in enumerate(["t", "q1", "x'", "q2"]):
        changed = [list(r) for r in rounds]
        changed[k][i] = (changed[k][i] + 1) % 2 ** b
        cases.append((f"{name} + 1 in a round", w, [tuple(r) for r in changed]))
    cases.append(("w + 1 (with the advice of w)", w + 1, rounds))
    for j, (t, q1, x, q2) in enumerate(rounds):
        m = w if (e >> (block.e_bits - 2 - j)) & 1 else 1
        if t + n < 2 ** b and q1 >= 1 and q2 + m < 2 ** b:
            changed = list(rounds)
            changed[j] = (t + n, q1 - 1, x, q2 + m)
            cases.append(("t + n, q1 - 1, q2 + m in a round (both equations hold, t >= n)", w, changed))
            break
    handle = world.shared_literal(wallet, "handle")
    groups = [(block.rp_literal(world), f"({handle}, {gacc.literal(b, ww, rr)})") for _, ww, rr in cases]
    path = runner.write_generated(f"tamper_{block.name_tag()}.garble.rs", standalone_source(block, world.curve))
    data = runner.run(path, groups)
    for (name, _, _), e_ in zip(cases, data["evals"]):
        must = "true" if name.startswith("honest") else "false"
        yield e_["result"] == must, f"accumulator (n = {b} bits): {name}", f"circuit = {e_['result']}"


def batch_cost_test(params):
    # the cost model of the batch depth (py/block_batch.py): compiled circuits must differ by exactly LEVEL_AND per
    # level and ROOT_AND per root
    from block_batch import LEVEL_AND, ROOT_AND
    counts = {}
    for depth, roots in [(2, 4), (3, 4), (2, 8)]:
        p = {**params, "batch_depth": depth, "batch_roots": roots}
        counts[(depth, roots)] = execute.run_block("batch", p, wallet_names=["valid"], count_only=True)["and"]
    level = counts[(3, 4)] - counts[(2, 4)]
    per_root = (counts[(2, 8)] - counts[(2, 4)]) / 4
    yield (level == LEVEL_AND and per_root == ROOT_AND,
           f"batch depth model: one level = {LEVEL_AND:,} AND, one root = {ROOT_AND} AND",
           f"compiled: one level {level:,}, one root {per_root:g}")


def statuslist_formula_test(params):
    # the exact gate counts of the status list (block_statuslist.gate_counts) against compiled circuits, also for
    # lengths that are not a power of two (padding)
    import block_statuslist
    keys = ["and", "xor", "not", "gates"]
    for n in [3, 100, 1024]:
        result = execute.run_block("statuslist", {**params, "statuslist_size": n}, wallet_names=["valid"],
                                   count_only=True)
        got = [result[key] for key in keys]
        want = [block_statuslist.gate_counts(n)[key] for key in keys]
        yield (got == want, f"status list formula, {n} entries: {want[0]:,} AND / {want[1]:,} XOR / {want[2]:,} NOT",
               "compiled " + " / ".join(f"{x:,}" for x in got[:3]))


def config_sum_test(params):
    # the rule for configurations at real size (py/table.py config_row): the sum of the four blocks + 3 AND gates,
    # minus the hashing that direct and its device binding share. At fast sizes it must give the AND gates of the
    # compiled configuration exactly
    import components
    import protocol
    curve = ec.get_curve(params["curve"])
    shared = components.direct_shared(components.measure_components(curve, params, log=lambda *a: None))["and"]
    blocks = {}
    for bid, extra in [("age", {}), ("batch", {}), ("direct", {}), ("indexedtree", {}), ("device", {}),
                       ("device-kbjwt", {"device_message": "kbjwt"})]:
        blocks[bid] = execute.run_block(bid.split("-")[0], {**params, **extra}, wallet_names=["valid"],
                                        count_only=True)["and"]
    # without the device binding (run --no-device): the sum of three blocks + 2 AND gates
    want = blocks["age"] + blocks["batch"] + blocks["indexedtree"] + 2
    got = protocol.run_config("batch", "indexedtree", params, with_device=False)
    passed = [n for n, r in zip(got["wallets"], got["results"]) if r == "true"]
    yield (got["correct"] and got["circuit"]["and"] == want
           and passed == ["valid", "exactly_18", "wrong_key", "replay", "wrong_client", "stale_iat"],
           f"one circuit without device binding, batch+indexedtree: {want:,} AND",
           f"compiled {got['circuit']['and']:,}, passed: {', '.join(passed)}")
    for presentation in ["batch", "direct"]:
        device = "device-kbjwt" if presentation == "direct" else "device"
        want = (blocks["age"] + blocks[presentation] + blocks["indexedtree"] + blocks[device] + 3
                - (shared if presentation == "direct" else 0))
        got = protocol.run_config(presentation, "indexedtree", params, wallet_names=["valid"], count_only=True)
        got = got.get("circuit", {}).get("and")
        yield (got == want, f"configuration = sum of its blocks, {presentation}+indexedtree: {want:,} AND"
               + (f" (with {shared:,} AND of shared hashing subtracted)" if presentation == "direct" else ""),
               f"compiled {got if got is None else f'{got:,}'}")


def root_signature_test(params):
    # batch issuance: the relying party uses the root list only if the issuer signed every root (outside the circuit)
    import block_batch
    world = World(params, names=["valid"])
    execute.prepare(world, [REGISTRY["batch"](params)])
    good = block_batch.verified_root_list(world) == world.root_list

    def rejected(change):
        saved = (list(world.root_list), list(world.root_signatures))
        change()
        try:
            block_batch.verified_root_list(world)
            return False
        except block_batch.RootListError:
            return True
        finally:
            world.root_list, world.root_signatures = saved

    def bad_signature():
        r, s = world.root_signatures[0]
        world.root_signatures[0] = (r, s % world.curve.n + 1)

    def foreign_root():
        # an attacker puts its own root into the list, with the signature of another root
        world.root_list[0] = [w ^ 1 for w in world.root_list[0]]
    yield good, "root list with the issuer's signatures: accepted by the relying party", ""
    yield rejected(bad_signature), "root list with a wrong signature: rejected by the relying party", ""
    yield rejected(foreign_root), "root list with a root the issuer didn't sign: rejected by the relying party", ""


def tests(params):
    yield from batch_cost_test(params)
    yield from statuslist_formula_test(params)
    yield from config_sum_test(params)
    yield from root_signature_test(params)
    yield from range_check_test(params)
    yield from accumulator_tamper_test(params)
    yield from tamper_test("device", params)
    yield from tamper_test("direct", params)
    yield from issuer_key_test(params)
    yield from checks_test(params)
    yield from mix_and_match_test(params)
    yield from revoked_test(params)
    yield from age_dates_test(params)
    yield from position_edges_test(params)
    yield from iat_window_test(params)
    yield from equal_x_test(params)
