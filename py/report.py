# Printing the numbers of a run.

import runner


def fmt_bytes(b):
    if b is None:
        return "-"
    for unit in ["B", "KB", "MB", "GB", "TB", "PB"]:
        if abs(b) < 1000:
            return f"{b:,.0f} B" if unit == "B" else f"{b:,.1f} {unit}"
        b /= 1000
    return f"{b:,.1f} EB"


def fmt_s(s):
    if s is None:
        return "-"
    if s < 1e-3:
        return f"{s * 1e6:,.1f} µs"
    if s < 1:
        return f"{s * 1e3:,.1f} ms"
    if s < 120:
        return f"{s:,.1f} s"
    if s < 7200:
        return f"{s / 60:,.1f} min"
    if s < 3 * 86400:
        return f"{s / 3600:,.1f} h"
    return f"{s / 86400:,.1f} days"


def fmt_int(x):
    return "-" if x is None else f"{x:,.0f}"


def eval_times(result):
    evals = result.get("evals", [])
    if not evals:
        return None, None, None
    plain = max(e["eval_s"] for e in evals)
    garbled = [e["garble"] for e in evals if "garble" in e]
    if not garbled:
        return plain, None, None
    return plain, max(g["garble_s"] for g in garbled), max(g["eval_s"] for g in garbled)


def show_result(result, wallets=None):
    # the numbers of one circuit, then one line per wallet: python (expected) next to the circuit
    lines = []
    if result.get("reused"):
        lines.append(f"  REUSED: the stored result of the same circuit from {result['reused']} (--reuse), not run now")
    if result["status"] == "not run":
        lines.append(f"  NOT RUN: {result['reason']}")
    else:
        lines.append(f"  gates: {fmt_int(result['gates'])} total = {fmt_int(result['and'])} AND + "
                     f"{fmt_int(result['xor'])} XOR + {fmt_int(result['not'])} NOT; input bits relying party "
                     f"{fmt_int(result['rp_bits'])}, wallet {fmt_int(result['wallet_bits'])}")
        plain, garble_s, geval_s = eval_times(result)
        gc_line = (f"  garbled circuit: {fmt_bytes(result['gc_bytes_rule'])} (JKO13, privacy-free: "
                   f"{runner.BYTES_PER_AND} B/AND, the relying party's inputs are public, no labels)")
        if "gc_bytes_measured" in result:
            gc_line += f", garbled tables measured {fmt_bytes(result['gc_bytes_measured'])}"
        lines.append(gc_line)
        times = f"  compile {fmt_s(result['compile_s'])}"
        if plain is not None:
            times += f", plaintext eval {fmt_s(plain)}"
        if garble_s is not None:
            times += f", garble {fmt_s(garble_s)}, evaluate garbled {fmt_s(geval_s)}"
        times += f", peak memory {result.get('peak_mb') or 0:,.0f} MB"
        lines.append(times)
    if "analytic" in result:
        a = result["analytic"]
        lines.append(f"  analytic: {fmt_int(a.get('and'))} AND, {fmt_int(a.get('gates'))} gates ({a.get('source', '')})")
    if result.get("results"):
        for name, exp, got in zip(wallets or result.get("wallets", []), result["expected"], result["results"]):
            mark = "ok" if exp == got else "WRONG"
            lines.append(f"  {name:<12} python = {exp:<5}  circuit = {got:<5}  {mark}")
    return "\n".join(lines)
