# ECDSA verification with advice: the equations the circuit checks, and the wallet's side that computes every value.
#
# Why advice: the wallet knows everything about its signature, so it can hand the circuit every intermediate value of
# the verification (s^-1, u1, u2, every slope and every intermediate point). The circuit then doesn't compute, it
# only checks equations, which is much cheaper (a common technique in zero-knowledge proofs; Frigo, shelat, "Anonymous
# Credentials from ECDSA", ePrint 2024/2010, also let the prover supply intermediate values of the verification):
#     modular inverse     w = s^-1          check  s * w - 1     = q * n      (instead of an inversion)
#     point addition      slope lam, P3     check  3 equations mod p          (3 products instead of ~12)
#     point doubling      slope lam, P3     check  3 equations mod p          (4 products instead of ~10)
# Every equation "S == 0 mod M" is checked as  S - q * M == 0  over the integers, with the quotient q as one more
# advice value (signed). The circuit computes S - q * M modulo 2^W with W large enough that the only multiple of
# 2^W in range is 0, so "== 0 mod 2^W" means "== 0".
#
# The same definitions are used by py/gen_ecdsa.py to write the circuit, so the two sides can't drift apart.
#
# Points are affine, so the point at infinity can't appear: the scalar multiplications add an offset point to every
# table entry (no entry is the point at infinity) and subtract the sum of all offsets at the end. The circuit rejects
# additions with x1 == x2 (the only case where the formula is wrong); for an honest wallet they happen with
# probability about 2^-bits per step.

from dataclasses import dataclass

import ec

# --- the equations ---------------------------------------------------------------------------------------------------
# A term is (coef, a, b): coef * a * b, coef * a (b = None) or the constant coef (a = b = None).
# An operand is a variable name, or ("diff", x, y) = x + 2M - y (never negative: x, y < 2^bits <= 2M).
# coef is a small integer (+-1, +-2, +-3) for the terms with variables.


@dataclass(frozen=True)
class Identity:
    name: str
    modulus: str            # "p" (field) or "n" (group order)
    terms: tuple


def diff(x, y):
    return ("diff", x, y)


def point_add_identities():
    # P3 = P1 + P2 with the slope lam = (y2 - y1) / (x2 - x1)
    return (
        Identity("add slope", "p", ((1, "lam", diff("x2", "x1")), (1, diff("y1", "y2"), None))),
        Identity("add x3", "p", ((1, "lam", "lam"), (-1, "x1", None), (-1, "x2", None), (-1, "x3", None))),
        Identity("add y3", "p", ((1, "lam", diff("x1", "x3")), (-1, "y1", None), (-1, "y3", None))),
    )


def point_double_identities(curve):
    # P3 = 2 * P1 with the slope lam = (3 x1^2 + a) / (2 y1)
    return (
        Identity("dbl slope", "p", ((2, "lam", "y1"), (-3, "x1", "x1"), (-curve.a, None, None))),
        Identity("dbl x3", "p", ((1, "lam", "lam"), (-2, "x1", None), (-1, "x3", None))),
        Identity("dbl y3", "p", ((1, "lam", diff("x1", "x3")), (-1, "y1", None), (-1, "y3", None))),
    )


def scalar_identities():
    # w = s^-1, u1 = z * w, u2 = r * w, all mod n
    return (
        Identity("s*w = 1", "n", ((1, "s", "w"), (-1, None, None))),
        Identity("u1 = z*w", "n", ((1, "z", "w"), (-1, "u1", None))),
        Identity("u2 = r*w", "n", ((1, "r", "w"), (-1, "u2", None))),
    )


def modulus(curve, identity):
    return curve.p if identity.modulus == "p" else curve.n


def operand_value(op, values, m):
    if isinstance(op, tuple):
        return values[op[1]] + 2 * m - values[op[2]]
    return values[op]


def operand_range(op, widths, m):
    if isinstance(op, tuple):
        low = 2 * m - (2 ** widths[op[2]] - 1)
        assert low >= 0, f"operand {op} can be negative"
        return low, 2 ** widths[op[1]] - 1 + 2 * m
    return 0, 2 ** widths[op] - 1


def evaluate(identity, values, m):
    total = 0
    for coef, a, b in identity.terms:
        if a is None:
            total += coef
        elif b is None:
            total += coef * operand_value(a, values, m)
        else:
            total += coef * operand_value(a, values, m) * operand_value(b, values, m)
    return total


def bounds(identity, widths, m):
    # (smallest, largest) value of S over all inputs of the given widths
    low = high = 0
    for coef, a, b in identity.terms:
        if a is None:
            lo, hi = coef, coef
        else:
            lo_a, hi_a = operand_range(a, widths, m)
            lo_b, hi_b = operand_range(b, widths, m) if b is not None else (1, 1)
            lo, hi = coef * lo_a * lo_b, coef * hi_a * hi_b
            if coef < 0:
                lo, hi = hi, lo
        low += lo
        high += hi
    return low, high


def signed_width(low, high):
    # bits of a two's complement number that holds every value in [low, high]
    w = 1
    while not (-(2 ** (w - 1)) <= low and high < 2 ** (w - 1)):
        w += 1
    return w


def layout(identity, widths, m, qw=None):
    # the quotient width QW and the arithmetic width W of one equation. If the circuit reads q with more bits (qw
    # given), W must cover every q of that width: else a wrong q could wrap around modulo 2^W
    low, high = bounds(identity, widths, m)
    if qw is None:
        qw = signed_width(low // m, -(-high // m))
    q_low, q_high = -(2 ** (qw - 1)), 2 ** (qw - 1) - 1
    worst = max(abs(high - q_low * m), abs(low - q_high * m))
    w = worst.bit_length() + 1
    # every single term must fit too (it is computed in W bits before adding)
    for coef, a, b in identity.terms:
        if a is not None:
            hi_a = operand_range(a, widths, m)[1]
            hi_b = operand_range(b, widths, m)[1] if b is not None else 1
            w = max(w, (abs(coef) * hi_a * hi_b).bit_length() + 1)
    return qw, w


def quotient(identity, values, m, qw):
    # the advice q of one equation; for wrong values (a forgery) the equation has no q: return 0, the circuit rejects
    total = evaluate(identity, values, m)
    if total % m != 0:
        return 0
    q = total // m
    if not -(2 ** (qw - 1)) <= q < 2 ** (qw - 1):
        return 0
    return q


# --- widths of all variables ---------------------------------------------------------------------------------------

def field_widths(curve):
    b = curve.bits
    return {name: b for name in ["x1", "y1", "x2", "y2", "x3", "y3", "lam", "x", "y", "t"]}


def scalar_widths(curve):
    nb = curve.n_bits
    return {name: nb for name in ["r", "s", "w", "z", "u1", "u2"]}


class Layout:
    # all widths of one curve: field bits B, scalar bits NB, the quotient width of a step (the same for additions
    # and doublings, so every step has the same type in the circuit), and of the other equations
    def __init__(self, curve):
        self.curve = curve
        self.B = curve.bits
        self.NB = curve.n_bits
        if self.B != self.NB:
            raise ValueError("the generator assumes as many bits for n as for p")
        fw, sw = field_widths(curve), scalar_widths(curve)
        self.step = point_add_identities() + point_double_identities(curve)
        self.step_qw = max(layout(i, fw, curve.p)[0] for i in self.step)
        self.scalar = scalar_identities()
        self.scalar_qw = [layout(i, sw, curve.n)[0] for i in self.scalar]
        self.fw, self.sw = fw, sw


# --- the wallet's side: steps with their advice ----------------------------------------------------------------------

@dataclass
class Step:
    lam: int
    x3: int
    y3: int
    q: tuple       # one quotient per equation


def step_values(p1, p2, lam, p3):
    values = {"x1": p1[0], "y1": p1[1], "lam": lam, "x3": p3[0], "y3": p3[1]}
    if p2 is not None:
        values.update({"x2": p2[0], "y2": p2[1]})
    return values


def add_step(lay, p1, p2):
    # P1 + P2 and its advice. Exceptional cases (x1 == x2, or a point at infinity from a forged signature) get
    # zero advice: the circuit rejects it
    curve = lay.curve
    if p1 is None or p2 is None or p1[0] == p2[0]:
        return p1, Step(0, 0, 0, (0, 0, 0))
    lam = (p2[1] - p1[1]) * ec.inv(p2[0] - p1[0], curve.p) % curve.p
    p3 = ec.add(curve, p1, p2)
    values = step_values(p1, p2, lam, p3)
    qs = tuple(quotient(i, values, curve.p, lay.step_qw) for i in point_add_identities())
    return p3, Step(lam, p3[0], p3[1], qs)


def double_step(lay, p1):
    curve = lay.curve
    if p1 is None or p1[1] == 0:
        return p1, Step(0, 0, 0, (0, 0, 0))
    lam = (3 * p1[0] * p1[0] + curve.a) * ec.inv(2 * p1[1], curve.p) % curve.p
    p3 = ec.double(curve, p1)
    values = step_values(p1, None, lam, p3)
    qs = tuple(quotient(i, values, curve.p, lay.step_qw) for i in point_double_identities(curve))
    return p3, Step(lam, p3[0], p3[1], qs)


# --- the constants: offset points and comb tables ---------------------------------------------------------------------

def windows(nbits, w):
    # (start bit, length) of every window, lowest first
    return [(j * w, min(w, nbits - j * w)) for j in range((nbits + w - 1) // w)]


def digits(k, nbits, w):
    return [(k >> start) & (2 ** length - 1) for start, length in windows(nbits, w)]


def offset(curve, label, j=0):
    return ec.hash_to_curve(curve, b"EudiGC offset " + label + j.to_bytes(4, "big"))


def comb_tables(curve, base, w, label):
    # table j, entry c = c * 2^(w j) * base + E_j (E_j: an offset point per table, so no entry is infinity and
    # entries of different tables don't collide). Returns (tables, sum of the offsets)
    tables = []
    offsets = None
    shifted = base
    for j, (start, length) in enumerate(windows(curve.n_bits, w)):
        e = offset(curve, label, j)
        offsets = ec.add(curve, offsets, e)
        table = []
        point = e
        for c in range(2 ** w):
            table.append(point)
            point = ec.add(curve, point, shifted)
        if any(entry is None for entry in table):
            raise ValueError("a table entry is the point at infinity, change the label")
        tables.append(table)
        shifted = ec.mul(curve, 2 ** w, shifted)
    return tables, offsets


class Constants:
    # everything the circuit has as constants for one curve and window choice: the comb tables of G, the offset D of
    # the variable-base table, the correction points
    def __init__(self, curve, fixed_window, var_window):
        self.curve = curve
        self.wf = fixed_window
        self.wv = var_window
        self.g_tables, self.g_offsets = comb_tables(curve, curve.g, fixed_window, b"G")
        self.d_var = offset(curve, b"D")
        # the variable-base loop adds D in every window: the result holds (sum of 2^(wv j)) * D
        self.c_var = sum(2 ** (var_window * j) for j in range(len(windows(curve.n_bits, var_window)))) % curve.n
        self.var_correction = ec.neg(curve, ec.add(curve, ec.mul(curve, self.c_var, self.d_var), self.g_offsets))


# --- traces: every advice value of one verification, in the order of the circuit ------------------------------------

def scalar_advice(lay, z, r, s):
    curve = lay.curve
    n = curve.n
    w = ec.inv(s, n) if s % n else 0
    u1, u2 = z * w % n, r * w % n
    values = {"r": r, "s": s, "w": w, "z": z, "u1": u1, "u2": u2}
    qs = tuple(quotient(i, values, n, qw) for i, qw in zip(lay.scalar, lay.scalar_qw))
    return {"w": w, "u1": u1, "u2": u2, "q": qs}


def comb_chain(lay, tables, scalar, acc=None):
    # sum of tables[j][digit j] over all windows: the first one starts the sum (if acc is None), the others are steps
    steps = []
    for j, d in enumerate(digits(scalar, lay.NB, lay.curve_constants.wf)):
        entry = tables[j][d]
        if acc is None:
            acc = entry
            continue
        acc, step = add_step(lay, acc, entry)
        steps.append(step)
    return acc, steps


def trace_variable(lay, consts, q, z, r, s):
    # ECDSA with a public key q that is an input of the circuit (the device key or the issuer key): u2 * Q with a
    # table built in the circuit, u1 * G with the comb tables of G, both added, then the correction
    lay.curve_constants = consts
    sc = scalar_advice(lay, z, r, s)
    # the table T[k] = k * Q + D, built with 2^wv - 1 additions
    table = [consts.d_var]
    table_steps = []
    for _ in range(2 ** consts.wv - 1):
        point, step = add_step(lay, table[-1], q)
        table.append(point)
        table_steps.append(step)
    # left to right: start with the top window, then per window wv doublings and one addition
    ds = digits(sc["u2"], lay.NB, consts.wv)
    acc = table[ds[-1]]
    window_steps = []
    for d in reversed(ds[:-1]):
        steps = []
        for _ in range(consts.wv):
            acc, step = double_step(lay, acc)
            steps.append(step)
        acc, step = add_step(lay, acc, table[d])
        steps.append(step)
        window_steps.append(steps)
    acc_g, comb_steps = comb_chain(lay, consts.g_tables, sc["u1"])
    total, step_1 = add_step(lay, acc, acc_g)
    result, step_2 = add_step(lay, total, consts.var_correction)
    return {"r": r, "s": s, "scalar": sc, "table": table_steps, "windows": window_steps,
            "comb": comb_steps, "final": [step_1, step_2], "R": result}


def accepts(curve, trace):
    # the check the circuit does at the end, in Python: x(R) mod n == r
    point = trace["R"]
    return point is not None and point[0] % curve.n == trace["r"]


# --- self test ------------------------------------------------------------------------------------------------------

def self_test():
    # every equation of an honest trace must have an exact quotient that fits into its width: quotient() is replaced
    # by a version that notes every equation where q * m is not the value of the equation
    global quotient
    plain_quotient = quotient
    wrong = []

    def noting_quotient(identity, values, m, qw):
        q = plain_quotient(identity, values, m, qw)
        if q * m != evaluate(identity, values, m):
            wrong.append(identity)
        return q
    quotient = noting_quotient
    try:
        return self_test_curves(wrong)
    finally:
        quotient = plain_quotient


def self_test_curves(wrong):
    checks = []
    for name in ["toy32", "P-256"]:
        curve = ec.get_curve(name)
        lay = Layout(curve)
        consts = Constants(curve, 4, 4)
        d, q = ec.keygen(curve)
        z = ec.hash_to_z(curve, b"self test")
        r, s = ec.sign(curve, d, z)
        tv = trace_variable(lay, consts, q, z, r, s)
        di, qi = ec.keygen(curve)
        ri, si = ec.sign(curve, di, z)
        tf = trace_variable(lay, consts, qi, z, ri, si)
        exact = not wrong
        bad = trace_variable(lay, consts, q, z ^ 1, r, s)
        checks.append((f"{name}: advice traces accept valid signatures (two keys), reject a wrong z",
                       exact and accepts(curve, tv) and accepts(curve, tf) and not accepts(curve, bad)))
    return checks
