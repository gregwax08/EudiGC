# The numbers of the thesis (chapter 8) for the scenario in eudigc.toml [real]:
#
#   py/eudigc.py table        every block, every configuration   -> results/scenario_<scenario>.md + .json
#                             the checks of the counted numbers  -> results/model_checks.md + .json
#   py/eudigc.py run --real   one configuration, printed; with --no-device also compiled as one circuit
#
# A block that fits into the RAM is compiled, evaluated for all test wallets and garbled ("measured"); the others are
# "counted" (Block.analytic): the ECDSA blocks from components compiled at P-256, the status list from the structure of
# its circuit, the accumulator from its generated code. A configuration is the sum of its blocks (config_row).

import json
import os
import platform
import re
import subprocess
import time
from datetime import date

import components
import config
import ec
import execute
import protocol
import report
import runner
from block_batch import LEVEL_AND, ROOT_AND, batch_cost, issuance_size
from block_statuslist import gate_counts
from blocks import REGISTRY, block_names, load_all, shared_types, variant

load_all()

# the status list sizes compiled to check its formula (1,000 is not a power of two: padding)
STATUS_SIZES = [1000, 2 ** 10, 2 ** 12, 2 ** 14]


def log(msg):
    print(msg, flush=True)


def machine():
    # the CPU name: Windows asks the system, Linux reads /proc/cpuinfo
    cpu = ""
    try:
        if os.name == "nt":
            cpu = subprocess.run(["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_Processor).Name"],
                                 capture_output=True, text=True, timeout=30).stdout.strip()
        else:
            with open("/proc/cpuinfo") as f:
                cpu = next((line.split(":", 1)[1].strip() for line in f if line.startswith("model name")), "")
    except Exception:
        pass
    cpu = cpu or platform.processor() or platform.machine()
    return f"{cpu}, {runner.total_ram_gb():.1f} GB RAM, {platform.system()} {platform.release()}"


# --- input bits ----------------------------------------------------------------------------------------------------

def type_bits(t):
    # the input bits of a Garble type, e.g. "([bool; 256], u32)" -> 288
    t = t.strip()
    if t == "()":
        return 0
    m = re.fullmatch(r"\[(.*); (\d+)\]", t)
    if m:
        return int(m.group(2)) * type_bits(m.group(1))
    if t.startswith("("):
        parts, depth, part = [], 0, ""
        for ch in t[1:-1]:
            depth += (ch in "([") - (ch in ")]")
            if ch == "," and depth == 0:
                parts.append(part)
                part = ""
            else:
                part += ch
        return sum(type_bits(p) for p in parts + [part] if p.strip())
    return {"bool": 1, "u8": 8, "u16": 16, "u32": 32, "u64": 64}[t]


def input_bits(blocks):
    # (relying party, wallet) input bits of some blocks in one circuit: the shared values are input only once
    types = shared_types(ec.get_curve(blocks[0].p["curve"]))
    return (sum(type_bits(b.rp_type()) for b in blocks),
            sum(type_bits(types[s]) for s in protocol.shared_names(blocks))
            + sum(type_bits(b.wallet_type()) for b in blocks))


def communication(and_gates, wallet_bits):
    # the bytes of one presentation with JKO13 (thesis 8.4): 16 per AND gate, one oblivious transfer per wallet input
    # bit (48 bytes), 22,672 for the base transfers and the consistency check of the OT extension with the security
    # parameter s = 128 bits. The wallet derives the challenges of the check from a hash of its own messages
    # (Fiat-Shamir; Masny and Rindal 2019, p. 26), so the relying party sends no challenges. The constant is the sum of
    #   18,560 = 128 base transfers x 145 bytes (Masny and Rindal 2019, p. 25)
    #    2,048 = s extra transfers x 16 bytes
    #    2,064 = the wallet's answer, 129 values of s bits
    #            (Keller, Orsini and Scholl 2015, ePrint 2015/546, Fig. 10, p. 16)
    return 16 * and_gates + 48 * wallet_bits + 22_672


# --- rows ----------------------------------------------------------------------------------------------------------

def block_row(name, params):
    # one block at the size of params, measured or counted
    log(f"  {name} ...")
    bid, p = variant(name, params)
    block = REGISTRY[bid](p)
    result = execute.run_block(bid, p)
    rp_bits, wallet_bits = input_bits([block])
    row = {"name": name, "sizes": block.sizes(), "rp_bits": rp_bits, "wallet_bits": wallet_bits}
    if result["status"] == "not run":
        gates = result.get("analytic")
        if not gates:
            # age, batch issuance and the trees have no analytic count
            raise SystemExit(f"{name} was not run: {result['reason']}. Close other programs, or raise max_ram_share in "
                             f"eudigc.toml, and run it again (`table --reuse` keeps what already ran)")
        row.update({"status": "counted", "source": gates["source"], "ram_estimate_mb": runner.estimate_mb(
            gates["gates"], True, block.estimate().get("bytes_per_gate"))})
    else:
        gates = result
        _, garble_s, eval_s = report.eval_times(result)
        row.update({"status": "measured", "source": "compiled, evaluated and garbled for all test wallets",
                    "compile_s": result["compile_s"], "garble_s": garble_s, "eval_garbled_s": eval_s,
                    "peak_mb": result.get("peak_mb"), "gc_bytes_measured": result.get("gc_bytes_measured"),
                    "wallets": result["wallets"], "expected": result["expected"], "results": result["results"],
                    "correct": result["correct"]})
        if result.get("reused"):
            row["source"] += f"; REUSED from the run of {result['reused']}"
    row.update({k: gates.get(k) for k in components.GATE_KEYS})
    row["gc_bytes"] = runner.gc_bytes(row["and"])
    log(f"    {row['and']:,} AND ({row['status']})" + ("" if row.get("correct", True) else "  WRONG RESULT"))
    return row


def config_names(presentation, revocation, device=True):
    # the names of the blocks of a configuration
    names = ["age", presentation, revocation]
    return names + ["device-kbjwt" if presentation == "direct" else "device"] if device else names


def config_row(presentation, revocation, params, rows, device=True):
    # a configuration = the sum of its blocks + the AND gates that combine their results. With the direct solution,
    # check 2 and the device binding hash the same signed document, which one circuit does only once: minus these gates
    # (components.direct_shared). At fast sizes this gives exactly the AND gates of the compiled configurations
    # (py/negative.py config_sum_test); the sums of the free XOR and NOT gates can be a few gates too high. device = False: without the device binding (thesis 8.4)
    blocks = protocol.config_blocks(presentation, revocation, params, device)
    names = config_names(presentation, revocation, device)
    row = {"name": f"{presentation} + {revocation}" + ("" if device else ", without device binding"),
           "parts": {n: rows[n]["and"] for n in names}, "joining": len(names) - 1, "shared": 0}
    row.update({k: sum(rows[n][k] for n in names) for k in components.GATE_KEYS})
    row["and"] += row["joining"]
    row["gates"] += row["joining"]
    if presentation == "direct" and device:
        shared = components.direct_shared(components.measure_components(ec.get_curve(params["curve"]), params,
                                                                        log=lambda *args: None))
        row["shared"] = shared["and"]
        for k in components.GATE_KEYS:
            row[k] -= shared[k]
    row["rp_bits"], row["wallet_bits"] = input_bits(blocks)
    row["gc_bytes"] = runner.gc_bytes(row["and"])
    row["communication_bytes"] = communication(row["and"], row["wallet_bits"])
    return row


def sum_text(row):
    parts = " + ".join(f"{v:,} ({k})" for k, v in row["parts"].items())
    shared = f" - {row['shared']:,} (hashing that both blocks share)" if row["shared"] else ""
    return f"{parts} + {row['joining']} (combining the checks){shared} = {row['and']:,}"


def run_real(presentation, revocation, params, device=True):
    # run --real: the blocks of one configuration and their sum
    what = "the whole protocol" if device else "without device binding:"
    log(f"== {what} {presentation}+{revocation}, {config.scenario_text(params)} ==")
    rows = {n: block_row(n, params) for n in config_names(presentation, revocation, device)}
    total = config_row(presentation, revocation, params, rows, device)
    log(f"\n  AND gates: {sum_text(total)}")
    log(f"  garbled circuit {report.fmt_bytes(total['gc_bytes'])}; communication with JKO13 "
        f"{total['communication_bytes'] / 1e6:,.1f} MB ({total['wallet_bits']:,} wallet input bits)")
    if any(r["status"] == "counted" for r in rows.values()):
        log("  \"counted\" blocks don't fit into the RAM; `table` checks how good the counts are")
    ok = all(r.get("correct", True) for r in rows.values())
    if not device:
        ok = run_one_circuit(presentation, revocation, params, total["and"]) and ok
    return ok


def run_one_circuit(presentation, revocation, params, block_sum):
    # run --real --no-device: the same blocks compiled as ONE circuit, which must have exactly the AND gates of the sum
    log("")
    result = protocol.run_config(presentation, revocation, params, verbose=True, with_device=False)
    if result["status"] == "not run":
        return False
    compiled = result["circuit"]["and"]
    log(f"  one circuit {compiled:,} AND, sum of the blocks {block_sum:,}: "
        + ("equal" if compiled == block_sum else "DIFFERENT"))
    return result["correct"] and compiled == block_sum


# --- results/ --------------------------------------------------------------------------------------------------------

BLOCK_LABELS = {"age": "Age and validity", "direct": "Presentation: ES256 (direct solution)",
                "batch": "Presentation: Merkle batch issuance", "device": "Device binding: minimal message",
                "device-kbjwt": "Device binding: key binding JWT (direct solution)",
                "statuslist": "Revocation: status list", "accumulator": "Revocation: RSA accumulator",
                "validtree": "Revocation: tree over the valid credentials", "sparsetree": "Revocation: sparse tree",
                "indexedtree": "Revocation: indexed tree"}
SIZE_LABELS = {"entries": "entries", "depth": "depth", "roots": "roots", "n": "bit modulus", "e": "bit primes"}


def size_text(sizes):
    parts = [f"depth {v}" if k == "depth" else f"{v:,} {SIZE_LABELS[k]}" for k, v in sizes.items() if k in SIZE_LABELS]
    return f" ({', '.join(parts)})" if parts else ""


def write(name, lines, data):
    os.makedirs(config.RESULTS, exist_ok=True)
    base = os.path.join(config.RESULTS, name)
    with open(base + ".md", "w", encoding="utf8") as f:
        f.write("\n".join(lines) + "\n")
    with open(base + ".json", "w", encoding="utf8") as f:
        json.dump({"date": date.today().isoformat(), **data}, f, indent=1, default=str)
    log(f"written: results/{name}.md and .json")


def produced():
    return (f"Produced by `py/eudigc.py table` on {date.today().isoformat()}, {machine()}, garble_lang 0.6.1. "
            f"More details are in the .json file.")


def write_scenario(params, rows, configs):
    lines = [f"# {config.scenario_text(params)}\n", produced(), "", "## The blocks (thesis 8.2)\n",
             "*Measured*: compiled, evaluated for all test wallets and garbled. *Counted*: too big for the RAM of this "
             "machine, see [model_checks.md](model_checks.md).\n",
             "| block | AND gates | | garbled circuit | compile | garble | evaluate | test wallets right | RAM |",
             "|---|--:|---|--:|--:|--:|--:|--:|--:|"]
    for r in rows.values():
        if r["status"] == "measured":
            right = sum(e == g for e, g in zip(r["expected"], r["results"]))
            rest = (f"{report.fmt_s(r['compile_s'])} | {report.fmt_s(r['garble_s'])} | "
                    f"{report.fmt_s(r['eval_garbled_s'])} | {right} of {len(r['results'])} | {r['peak_mb'] or 0:,.0f} MB")
        else:
            rest = f"- | - | - | - | ~{r['ram_estimate_mb'] / 1024:,.0f} GB needed"
        lines.append(f"| {BLOCK_LABELS[r['name']]}{size_text(r['sizes'])} | {r['and']:,} | {r['status']} | "
                     f"{report.fmt_bytes(r['gc_bytes'])} | {rest} |")
    lines += ["", "## The whole protocol (thesis 8.3 and 8.4)\n",
              "Age + presentation + revocation + device binding: the sum of the blocks above + 3 AND gates that combine "
              "the checks. With the direct solution, minus the hashing that its two blocks share. Communication = "
              "16 A + 48 h + 22,672 bytes for A AND gates and h wallet input bits.\n",
              "| configuration | AND gates | wallet input bits | garbled circuit | communication | at 100 Mbit/s |",
              "|---|--:|--:|--:|--:|--:|"]
    for r in configs:
        lines.append(f"| {r['name']} | {r['and']:,} | {r['wallet_bits']:,} | {r['gc_bytes'] / 1e6:,.1f} MB | "
                     f"{r['communication_bytes'] / 1e6:,.1f} MB | {report.fmt_s(r['communication_bytes'] * 8 / 1e8)} |")
    best = configs[0]
    lines += ["", f"Fewest AND gates: **{best['name']}** = {sum_text(best)}."]
    write(f"scenario_{config.scenario_name(params)}", lines,
          {"params": params, "blocks": list(rows.values()), "configurations": configs})


def compare_table(first, rows):
    # rows = (label, compiled, counted); compiled None: didn't fit into the free RAM now
    lines = [f"| {first} | compiled AND | counted AND | difference |", "|---|--:|--:|--:|"]
    for label, compiled, counted in rows:
        lines.append(f"| {label} | " + (f"{compiled:,} | {counted:,} | {counted / compiled - 1:+.2%} |" if compiled
                                        else f"not run (RAM) | {counted:,} | - |"))
    return lines + [""]


def model_checks(params):
    log("== checking the counts against compiled circuits ==")
    curve = ec.get_curve(params["curve"])
    comp = components.measure_components(curve, params, log)
    device = components.device_model(curve, params, comp)
    ecdsa = [r for name in ["toy32", "toy48"] for r in components.validate(name, params, log)]
    status = []
    for n in STATUS_SIZES:
        result = execute.run_block("statuslist", {**params, "statuslist_size": n}, ["valid"], count_only=True)
        status.append((f"{n:,} entries", result.get("and"), gate_counts(n)["and"]))
        log(f"    status list, {n:,} entries: compiled {result.get('and')}, counted {gate_counts(n)['and']}")
    acc = components.validate_accumulator(config.params_for("fast"), log)

    lines = ["# How good are the counted numbers?\n", produced(), "",
             "Blocks that don't fit into the RAM at real size are counted. Here the same counts stand next to circuits "
             "that do compile.\n",
             "## ECDSA (device binding, direct solution)\n",
             f"Counted = every part of the circuit compiled alone x how often the circuit uses it. Device binding at "
             f"{curve.name}:\n",
             "| part | times | AND gates of one | AND gates |", "|---|--:|--:|--:|"]
    lines += [f"| {name} | {count} | {gates:,} | {count * gates:,} |" for name, count, gates in device["terms"]]
    lines += [f"| **sum** | | | **{device['and']:,}** |", "",
              "The same count for whole blocks on small test curves (32 and 48 bits), which compile. It is slightly too "
              "high, because garble_lang shares a few gates between the parts:\n"]
    lines += compare_table("block", [(f"{r['block']}, {r['curve']}", r.get("compiled_and"), r["model_and"])
                                     for r in ecdsa])
    lines += ["## Status list\n", "Counted = the exact number of multiplexers in the tree + the check of the position.\n"]
    lines += compare_table("list", status)
    lines += ["## RSA accumulator\n",
              "Counted = every AND of the generated code. Whole blocks at small moduli, one of the (equal) rounds at "
              "larger ones:\n"]
    lines += compare_table("circuit", [(f"{r['n']}-bit modulus, {r['what']}", r.get("compiled_and"), r["model_and"])
                                       for r in acc])
    n = params["credentials"]
    best = issuance_size({**params, "batch_depth": "auto", "batch_roots": "auto"})[0]
    lines += ["## The depth of the batch trees\n",
              f"One tree level costs {LEVEL_AND:,} AND gates, one root of the root list {ROOT_AND} (measured, checked by "
              f"`test`). A deeper tree has more levels but fewer roots; for {n:,} credentials:\n",
              "| depth | roots | AND gates of levels and roots |", "|--:|--:|--:|"]
    for d in range(max(1, best - 2), best + 3):
        cost = f"{batch_cost(n, d):,}"
        lines.append(f"| {d} | {-(-n // 2 ** d):,} | {f'**{cost}**' if d == best else cost} |")
    write("model_checks", lines, {"device": device, "ecdsa": ecdsa, "statuslist": status, "accumulator": acc})


def main():
    start = time.time()
    params = config.params_for("real")
    log(f"== every block, {config.scenario_text(params)} ==")
    rows = {name: block_row(name, params) for name in block_names()}
    configs = sorted((config_row(p, r, params, rows) for p in config.PRESENTATIONS for r in config.REVOCATIONS),
                     key=lambda r: r["and"])
    best = configs[0]["name"].split(" + ")
    configs.append(config_row(*best, params, rows, device=False))
    log("== the whole protocol ==")
    for r in configs:
        log(f"  {r['name']}: {r['and']:,} AND")
    write_scenario(params, rows, configs)
    model_checks(params)
    log(f"table took {(time.time() - start) / 60:.1f} min")
    return all(r.get("correct", True) for r in rows.values())
