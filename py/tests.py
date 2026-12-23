# The test harness: py -3.12 py/eudigc.py test [--only unit|blocks|negative|protocol|<block>]
#
# 1. unit tests of the Python side (SHA-256, curves, ECDSA, advice)
# 2. every block alone, with all test wallets (py/world.py): the circuit must give exactly the Python reference, the
#    wallets valid and exactly_18 must pass, and the block must reject the wallets of its check (RESPONSIBLE below):
#        check 1 (age) -> minor, almost_18, expired, not_yet_valid
#        check 2 (direct, batch) -> forged, forged_sig
#        check 3 (device) -> wrong_key, replay, wrong_client (+ stale_iat with the key binding JWT)
#        check 4 (every revocation variant) -> revoked
#    and the same for the block variants of VARIANTS
# 3. negative tests that need more than a test wallet (py/negative.py): tampered ECDSA and accumulator advice, the
#    range check x < p, mix and match, one circuit for two issuers
# 4. the whole protocol (every presentation x revocation): valid and exactly_18 pass, every other test wallet is
#    rejected (stale_iat only where the device signs a key binding JWT)
# Each test prints one line; the summary at the end lists the failures. Results also go to results/raw/.
# A circuit that doesn't fit into the free RAM (the memory guard, py/runner.py) is reported as NOT RUN with the reason,
# not as a failure of the check; the summary counts it, and the command fails.

import time
import traceback

import config
import runner
from blocks import REGISTRY, load_all

load_all()

MUST_PASS = ["valid", "exactly_18"]
# block variants tested beside the defaults of the preset: (block, parameter overrides)
VARIANTS = [("device", {"device_message": "kbjwt"}), ("accumulator", {"rsa_bits": 64})]
# the test wallets (py/world.py) each kind of block must reject: one negative case per check of 7.1
RESPONSIBLE = {"age": ["minor", "almost_18", "expired", "not_yet_valid"], "presentation": ["forged", "forged_sig"],
               "device": ["wrong_key", "replay", "wrong_client"], "revocation": ["revoked"]}


def responsible(bid, params):
    # the wallets block bid must reject; the key binding JWT (direct solution) also checks the iat
    names = RESPONSIBLE[REGISTRY[bid].kind]
    if bid == "device" and params.get("device_message") == "kbjwt":
        names = names + ["stale_iat"]
    return names


def unit_tests():
    import ec
    import sha256
    checks = []
    checks.append(("sha256_compress + padding == hashlib", sha256.check()))
    for name in ["toy32", "toy48", "P-256"]:
        curve = ec.get_curve(name)
        on_curve = ec.is_on_curve(curve, curve.g) and ec.mul(curve, curve.n, curve.g) is None
        d, q = ec.keygen(curve)
        z = ec.hash_to_z(curve, b"unit test")
        r, s = ec.sign(curve, d, z)
        good = ec.verify(curve, q, z, r, s) and not ec.verify(curve, q, z ^ 1, r, s)
        checks.append((f"{name}: G on curve, n*G = O, ECDSA sign/verify", on_curve and good))
    import ecdsa_advice
    checks.extend(ecdsa_advice.self_test())
    return checks


def block_test(bid, params):
    import execute
    result = execute.run_block(bid, params)
    exp = dict(zip(result["wallets"], result["expected"]))
    got = dict(zip(result["wallets"], result["results"]))
    problems = []
    if not result["correct"]:
        wrong = [n for n in exp if exp[n] != got[n]]
        problems.append(f"circuit differs from Python for {wrong}: python {[exp[n] for n in wrong]}, "
                        f"circuit {[got[n] for n in wrong]}")
    for name in MUST_PASS:
        if got.get(name) != "true":
            problems.append(f"{name} must pass, got {got.get(name)}")
    for name in responsible(bid, params):
        if got.get(name) != "false":
            problems.append(f"{name} must be rejected, got {got.get(name)}")
    return result, problems


def main(only, preset="fast"):
    params = config.params_for(preset)
    runner.STRICT = True
    start = time.time()
    failures = []
    not_run = []
    lines = []

    def record(name, ok, detail=""):
        # ok: True / False, or None = not run (too little free RAM)
        word = {True: "PASS", False: "FAIL", None: "NOT RUN"}[ok]
        line = f"{word}  {name}" + (f"  ({detail})" if detail else "")
        print(line, flush=True)
        lines.append(line)
        if ok is None:
            not_run.append(line)
        elif not ok:
            failures.append(line)

    if only in (None, "unit"):
        print("== unit tests ==")
        for name, ok in unit_tests():
            record(name, ok)

    blocks = [(b, {}) for b in REGISTRY if only in (None, "blocks", b)]
    blocks += [(b, extra) for b, extra in VARIANTS if only in (None, "blocks", b)]
    if blocks:
        print(f"\n== blocks alone (preset {preset}) ==")
    for bid, extra in blocks:
        variant = ", ".join(f"{k}={v}" for k, v in extra.items())
        name = f"{bid} ({variant})" if extra else bid
        try:
            result, problems = block_test(bid, {**params, **extra})
            got = ", ".join(f"{n}={r}" for n, r in zip(result["wallets"], result["results"]))
            record(f"block {name}: {result['and']:,} AND", not problems, "; ".join(problems) or got)
            suffix = "".join(f"_{k}{v}" for k, v in extra.items())
            runner.save_raw(f"test_block_{bid}{suffix}_{preset}", result)
        except runner.NotRun as e:
            record(f"block {name}", None, str(e))
        except Exception as e:
            record(f"block {name}", False, f"{type(e).__name__}: {e}")
            traceback.print_exc()

    if only in (None, "negative"):
        import negative
        print("\n== beyond the test wallets: the four checks, mix and match, revocation, edge cases, models, advice ==")
        try:
            for ok, name, detail in negative.tests(params):
                record(name, ok, detail)
        except runner.NotRun as e:
            record("negative tests: this one and the rest of the group", None, str(e))
        except Exception as e:
            record("negative tests", False, f"{type(e).__name__}: {e}")
            traceback.print_exc()

    if only in (None, "protocol"):
        import protocol
        print(f"\n== the whole protocol, every configuration ({preset} sizes) ==")
        for ok, name, detail in protocol.tests(params):
            record(name, ok, detail)

    passed = len(lines) - len(failures) - len(not_run)
    print(f"\n{passed} passed, {len(failures)} failed, {len(not_run)} not run, {time.time() - start:.0f} s")
    for line in failures + not_run:
        print("  " + line)
    return not failures and not not_run
