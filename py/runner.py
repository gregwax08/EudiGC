# Calling the Rust runner (target/release/eudi-gc, .exe on Windows) and reading its numbers.
# One run = one compile + any number of input groups (relying party, wallet), each evaluated in plaintext and, with
# garble=True, also garbled and evaluated for real. The runner's last line is "JSON {...}" with all numbers.

import ctypes
import hashlib
import json
import os
import subprocess
import time

from config import GENERATED, RAW, RUNNER

# RAM per gate while garble_lang compiles: every gate sits in a list, a hash table and a set. Measured (peak - BASE_MB)
# / gates on the circuits of results/raw/: the status list 125-130 bytes (BYTES_PER_GATE, the default), SHA-256 and
# tree circuits 85-151 (the most: the tree over the valid credentials at depth 27), big-number arithmetic more: ECDSA on the toy curves
# 140-185, the accumulator 113-208 (n = 32 to 1024 bits), the P-256 steps (point addition, doubling)
# 380-440 (the scalar check ~1,100, but it is 1 of ~600 parts of the ECDSA check). Blocks with such circuits give
# their own value as estimate()["bytes_per_gate"]. Plus the garbled labels (2 x 16 bytes per wire) when garbling.
# Used only to decide whether a circuit may be compiled at all.
BYTES_PER_GATE = 130
BYTES_PER_GATE_SHA = 155
BYTES_PER_GATE_ECDSA_TOY = 200
BYTES_PER_GATE_ECDSA_P256 = 470
BYTES_PER_GATE_BIGNUM = 210
BYTES_PER_GATE_GARBLE = 32
BASE_MB = 20


def ecdsa_bytes_per_gate(curve_bits):
    # the toy curves (32 / 48 bits) or P-256
    return BYTES_PER_GATE_ECDSA_TOY if curve_bits <= 64 else BYTES_PER_GATE_ECDSA_P256


# The garbled circuit of the zero-knowledge protocol JKO13 (Jawurek, Kerschbaum, Orlandi, CCS 2013): the relying party
# garbles, the wallet evaluates and proves that the circuit outputs true. The wallet knows every wire value (its own
# inputs and the relying party's), so the garbling needs no privacy: privacy-free garbling (Frederiksen, Nielsen, Orlandi
# 2015; the half-gates form of Zahur, Rosulek, Evans 2015) sends one 128-bit ciphertext = 16 bytes per AND gate, XOR
# and NOT are free. This is also exactly what the real garbling in the runner produces (GC_SCHEME, checked in run()).
# The relying party's inputs (today, threshold, roots, status list, issuer key, ...) are part of the public statement in
# JKO13, so no labels are sent for them: 0 bytes per relying party input bit. The wallet's input bits need one committing
# oblivious transfer each (counted as wallet input bits, not done).
GC_SCHEME = "privacy-free"
BYTES_PER_AND = 16
BYTES_PER_RP_BIT = 0


class RunnerError(Exception):
    pass


def free_ram_mb():
    # free physical memory, from GlobalMemoryStatusEx (Windows)
    class MemoryStatus(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong), ("total_phys", ctypes.c_ulonglong),
                    ("avail_phys", ctypes.c_ulonglong), ("total_page", ctypes.c_ulonglong),
                    ("avail_page", ctypes.c_ulonglong), ("total_virtual", ctypes.c_ulonglong),
                    ("avail_virtual", ctypes.c_ulonglong), ("avail_extended", ctypes.c_ulonglong)]
    try:
        status = MemoryStatus()
        status.length = ctypes.sizeof(MemoryStatus)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status))
        return status.avail_phys / 2 ** 20
    except AttributeError:
        # not Windows: MemAvailable from /proc/meminfo
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) / 1024
    return 0.0


def total_ram_gb():
    if os.name != "nt":
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2 ** 30

    class MemoryStatus(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong), ("total_phys", ctypes.c_ulonglong),
                    ("rest", ctypes.c_ulonglong * 6)]
    status = MemoryStatus()
    status.length = ctypes.sizeof(MemoryStatus)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status))
    return status.total_phys / 2 ** 30


def estimate_mb(gates, garble=False, bytes_per_gate=None):
    per_gate = (bytes_per_gate or BYTES_PER_GATE) + (BYTES_PER_GATE_GARBLE if garble else 0)
    return BASE_MB + gates * per_gate / 2 ** 20


def fits(gates, max_share, garble=False, bytes_per_gate=None):
    # may a circuit with this many gates be compiled now? (estimate, free RAM)
    need = estimate_mb(gates, garble, bytes_per_gate)
    free = free_ram_mb()
    return need <= max_share * free, need, free


# The tests (py/tests.py) set STRICT: there a circuit that doesn't fit into the free RAM stops the test with NotRun
# (reported as NOT RUN, not as a wrong result). Elsewhere it gives a "not run" result with an analytic count
STRICT = False


class NotRun(Exception):
    pass


def stop_if_strict(reason):
    if STRICT:
        raise NotRun(f"{reason}. Too little free RAM: close other programs and run it again")


def gc_bytes(and_gates, rp_bits=0):
    # the garbled tables (+ nothing for the relying party's input bits: they are public)
    return and_gates * BYTES_PER_AND + rp_bits * BYTES_PER_RP_BIT


def write_generated(name, text):
    # write a circuit or an input into generated/ and return the path
    os.makedirs(GENERATED, exist_ok=True)
    path = os.path.join(GENERATED, name)
    with open(path, "w", encoding="utf8") as f:
        f.write(text)
    return path


def input_args(circuit, groups):
    # the inputs as command line arguments: Garble literals, long ones in files (the Windows command line takes at most
    # 32,767 characters)
    args = []
    for g, group in enumerate(groups):
        for party, literal in enumerate(group):
            if len(literal) > 2000:
                literal = "@" + write_generated(f"input_{os.path.basename(circuit)}_{g}_{party}.txt", literal)
            args.append(literal)
    return args


def check_runner():
    if not os.path.exists(RUNNER):
        raise SystemExit(f"the runner {RUNNER} doesn't exist yet: build it with `cargo build --release`")


def run(circuit, groups=(), garble=False, timeout=None):
    # compile the circuit and evaluate every (relying party, wallet) group
    check_runner()
    args = [RUNNER, circuit] + (["--garble"] if garble else []) + input_args(circuit, groups)
    start = time.perf_counter()
    r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    wall = time.perf_counter() - start
    lines = r.stdout.strip().splitlines()
    if r.returncode != 0 or not lines or not lines[-1].startswith("JSON "):
        raise RunnerError(f"runner failed on {circuit} (exit {r.returncode}):\n{r.stderr.strip()[-3000:]}")
    data = json.loads(lines[-1][len("JSON "):])
    schemes = {e["garble"].get("scheme") for e in data["evals"] if "garble" in e}
    if schemes - {GC_SCHEME}:
        raise RunnerError(f"{RUNNER} garbles with {schemes - {GC_SCHEME}}, the size model expects {GC_SCHEME!r}: "
                          f"rebuild the runner (cargo build --release)")
    data["wall_s"] = wall
    data["circuit"] = os.path.relpath(circuit)
    return data


# `--reuse` (py/eudigc.py table): normally every circuit is compiled and run anew. With --reuse, a result stored in
# results/raw/ is used again, but only if it was made from a byte-identical circuit text (its SHA-256 is stored with
# it): the same circuit has the same gates. Its times and evaluation results are those of the earlier run.
REUSE = False


def run_cached(name, source, groups=(), garble=False):
    # write the circuit to generated/<name>.garble.rs, compile and evaluate it (run), or reuse a stored run of the
    # same circuit text (REUSE). Every new run is stored as results/raw/run_<name>.json
    digest = hashlib.sha256(source.encode("utf8")).hexdigest()
    key = "run_" + name
    if REUSE:
        old = load_raw(key)
        if (old and old.get("source_sha256") == digest and old.get("garbled") == garble
                and len(old.get("evals", [])) == len(groups)):
            old["reused"] = old.get("time") or True
            return old
    path = write_generated(name + ".garble.rs", source)
    data = run(path, groups, garble)
    data["source_sha256"] = digest
    data["garbled"] = garble
    data["time"] = time.strftime("%Y-%m-%d %H:%M:%S")
    save_raw(key, data)
    return data


def results_of(data):
    # the plaintext results of all groups, as "true" / "false" / ..., and the garbled ones if there are any
    plain = [e["result"] for e in data["evals"]]
    garbled = [e["garble"]["result"] for e in data["evals"] if "garble" in e]
    return plain, garbled


def raw_path(name):
    return os.path.join(RAW, name + ".json")


def load_raw(name):
    path = raw_path(name)
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return None


def save_raw(name, data):
    os.makedirs(RAW, exist_ok=True)
    with open(raw_path(name), "w") as f:
        json.dump(data, f, indent=1)
