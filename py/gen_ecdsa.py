# Writes the Garble code of ECDSA verification with advice (py/ecdsa_advice.py explains the idea).
#
# Garble has no integers above 64 bits, so a field element of P-256 is a [bool; 256], lowest bit first, and this
# generator writes the arithmetic on single bits as straight-line code:
#   - adders: ripple carry with 1 AND gate per bit (carry = ((a ^ c) & (b ^ c)) ^ c), the adder of
#     Kolesnikov, Sadeghi, Schneider (CANS 2009, ePrint 2009/411); Garble's own + needs 3
#   - products: Karatsuba and Ofman 1962 (3 half-size products + additions), schoolbook (2 AND gates per bit pair) for small ones
#   - q * M with the constant modulus: one addition per non-zero digit of M in signed binary (NAF)
#   - multiplexers: x0 ^ (s & (x0 ^ x1)), 1 AND gate per bit; with constant inputs (the comb tables) most fold away
#     (Kolesnikov, Schneider, ICALP 2008)
# The NAF and the window methods for scalar multiplication are the textbook ones (Hankerson, Menezes, Vanstone: Guide to
# Elliptic Curve Cryptography, 2004, section 3.3).
# Straight-line code instead of loops over arrays: garble_lang 0.6.1 builds a full multiplexer tree for every array
# access, even with a constant index, so loops over big arrays compile far too slowly. The generator folds constants
# and reuses equal expressions itself, so the code stays small; Garble then also shares equal gates.
#
# The Garble functions it writes (B = bits of a field element, NB = bits of n):
#   mul_AxB, sqr_A                     products of bit arrays
#   ec_add_<curve>, ec_dbl_<curve>     one checked point addition / doubling step (3 equations mod p each)
#   ec_scalars_<curve>                 w = s^-1, u1 = z w, u2 = r w (mod n), r and s in [1, n-1]
#   ec_final_<curve>                   x(R) mod n == r
#   ec_comb_<label>_<j>                lookup in the constant comb table j of the base point <label> (G)
#   ec_select_<curve>_<w>              lookup in the table k * Q + D that the circuit built itself
#   ecdsa_<curve>                      the whole verification with a public key that is an input of the circuit (the
#                                      device key from the credential, or the issuer key of the relying party)

import re

import ecdsa_advice as adv

TRUE, FALSE = "true", "false"


def naf(k):
    # the non-zero digits (position, +1/-1) of k in non-adjacent form: fewest additions for q * k
    digits = []
    i = 0
    while k > 0:
        if k & 1:
            d = 2 - (k % 4)
            k -= d
            digits.append((i, d))
        k >>= 1
        i += 1
    return digits


def const_bits(value, width):
    # a constant (two's complement if negative) as bits, lowest first
    value %= 2 ** width
    return [TRUE if (value >> i) & 1 else FALSE for i in range(width)]


def arr(bits):
    return "[" + ", ".join(bits) + "]"


def pad(bits, width):
    return (list(bits) + [FALSE] * width)[:width]


_CALL = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\(")
_GATE = re.compile(r"!?(\w+) ([&^]) !?(\w+)")
_NEG = re.compile(r"!([A-Za-z_]\w*)")


class Fn:
    # one Garble function, written line by line; every operation on single bools folds constants first and reuses
    # an earlier variable for an equal expression.
    # It also counts what it writes: every "a & b" is one AND gate, every "a ^ b" one XOR gate, every negated variable
    # one NOT gate, plus the functions it calls (once per call). That is the gate count of the function as written
    # (Products.gates); Garble can only share or fold a few more (checked against compiled circuits).
    def __init__(self, name, params, ret):
        self.name, self.params, self.ret = name, params, ret
        self.lines = []
        self.count = 0
        self.memo = {}
        self.ands = self.xors = 0
        self.negs = set()
        self.calls = []

    def let(self, expr):
        if expr in self.memo:
            return self.memo[expr]
        name = f"v{self.count}"
        self.count += 1
        self.lines.append(f"    let {name} = {expr};")
        self.memo[expr] = name
        call = _CALL.match(expr)
        if call:
            self.calls.append(call.group(1))
        else:
            gate = _GATE.fullmatch(expr)
            if gate:
                if gate.group(2) == "&":
                    self.ands += 1
                else:
                    self.xors += 1
        self.negs.update(_NEG.findall(expr))
        return name

    def raw(self, line, calls=()):
        # a line written as it is (e.g. destructuring a tuple); calls = the functions it calls, for the count
        self.lines.append("    " + line)
        self.calls += list(calls)

    def unpack(self, name, width):
        return [self.let(f"{name}[{i}usize]") for i in range(width)]

    def source(self, result):
        self.negs.update(_NEG.findall(result))
        params = ", ".join(f"{n}: {t}" for n, t in self.params)
        body = "\n".join(self.lines)
        return f"fn {self.name}({params}) -> {self.ret} {{\n{body}\n    {result}\n}}\n"

    def stats(self):
        return self.ands, self.xors, len(self.negs), list(self.calls)

    # --- single bits ---
    def not_(self, a):
        if a == TRUE:
            return FALSE
        if a == FALSE:
            return TRUE
        return a[1:] if a.startswith("!") else "!" + a

    def xor(self, a, b):
        if a == FALSE:
            return b
        if b == FALSE:
            return a
        if a == TRUE:
            return self.not_(b)
        if b == TRUE:
            return self.not_(a)
        if a == b:
            return FALSE
        if a == self.not_(b):
            return TRUE
        # a NOT on an input is moved outside, so x ^ y and !x ^ y share one XOR gate
        flip = a.startswith("!") != b.startswith("!")
        a, b = a.lstrip("!"), b.lstrip("!")
        a, b = min(a, b), max(a, b)
        result = self.let(f"{a} ^ {b}")
        return self.not_(result) if flip else result

    def and_(self, a, b):
        if a == FALSE or b == FALSE:
            return FALSE
        if a == TRUE:
            return b
        if b == TRUE:
            return a
        if a == b:
            return a
        if a == self.not_(b):
            return FALSE
        a, b = min(a, b), max(a, b)
        return self.let(f"{a} & {b}")

    def or_(self, a, b):
        return self.not_(self.and_(self.not_(a), self.not_(b)))

    def mux(self, s, x0, x1):
        # s ? x1 : x0 with one AND gate
        if x0 == x1:
            return x0
        if s == TRUE:
            return x1
        if s == FALSE:
            return x0
        return self.xor(x0, self.and_(s, self.xor(x0, x1)))

    def full_add(self, a, b, c):
        if c == FALSE:
            return self.xor(a, b), self.and_(a, b)
        if a == FALSE:
            return self.xor(b, c), self.and_(b, c)
        if b == FALSE:
            return self.xor(a, c), self.and_(a, c)
        s = self.xor(self.xor(a, b), c)
        carry = self.xor(self.and_(self.xor(a, c), self.xor(b, c)), c)
        return s, carry

    # --- numbers as lists of bits, lowest first ---
    def add(self, xs, ys, width, cin=FALSE):
        # (xs + ys + cin) mod 2^width
        xs, ys = pad(xs, width), pad(ys, width)
        out = []
        c = cin
        for i in range(width):
            if i == width - 1:
                out.append(self.xor(self.xor(xs[i], ys[i]), c))
            else:
                s, c = self.full_add(xs[i], ys[i], c)
                out.append(s)
        return out

    def sub(self, xs, ys, width):
        # (xs - ys) mod 2^width = xs + ~ys + 1
        return self.add(xs, [self.not_(y) for y in pad(ys, width)], width, TRUE)

    def or_all(self, bits):
        bits = list(bits)
        while len(bits) > 1:
            nxt = [self.or_(bits[i], bits[i + 1]) for i in range(0, len(bits) - 1, 2)]
            if len(bits) % 2:
                nxt.append(bits[-1])
            bits = nxt
        return bits[0] if bits else FALSE

    def and_all(self, bits):
        return self.not_(self.or_all([self.not_(b) for b in bits]))

    def is_zero(self, bits):
        return self.not_(self.or_all(bits))

    def equal(self, xs, ys):
        width = max(len(xs), len(ys))
        return self.is_zero([self.xor(x, y) for x, y in zip(pad(xs, width), pad(ys, width))])

    def less_than(self, xs, ys):
        # xs < ys (unsigned, both variable): the carry out of xs + ~ys + 1 is 0 exactly if xs < ys, 1 AND gate per bit
        width = max(len(xs), len(ys))
        c = TRUE
        for x, y in zip(pad(xs, width), pad(ys, width)):
            ny = self.not_(y)
            c = self.xor(self.and_(self.xor(x, c), self.xor(ny, c)), c)
        return self.not_(c)

    def less_than_const(self, xs, c):
        # xs < c (unsigned): the borrow out of xs - c, 1 AND gate per bit
        if c >= 2 ** len(xs):
            return TRUE
        borrow = FALSE
        for i, x in enumerate(xs):
            if (c >> i) & 1:
                borrow = self.or_(self.not_(x), borrow)
            else:
                borrow = self.and_(self.not_(x), borrow)
        return borrow


class Products:
    # collects Garble functions; products of bit arrays are separate functions (written once, called often).
    # Used by Gen (ECDSA) and by py/gen_accumulator.py (the RSA accumulator)
    def __init__(self, karatsuba_base=24):
        self.base = karatsuba_base
        self.funcs = {}
        self.stats = {}          # name -> (AND, XOR, NOT, called functions) as written, for gates()
        self._gates = {}

    def functions(self):
        return list(self.funcs.items())

    def add_function(self, f, result):
        self.funcs[f.name] = f.source(result)
        self.stats[f.name] = f.stats()
        self._gates.clear()
        return f.name

    def gates(self, name):
        # (AND, XOR, NOT) of one call of the function `name` as written: its own gates + those of every call it makes.
        # Garble compiles every call as a copy, so this is the gate count of the circuit up to the few gates Garble
        # shares between calls or folds (an upper bound, checked against compiled circuits)
        if name not in self._gates:
            ands, xors, nots, calls = self.stats[name]
            total = [ands, xors, nots]
            for callee in calls:
                total = [x + y for x, y in zip(total, self.gates(callee))]
            self._gates[name] = tuple(total)
        return self._gates[name]

    # --- products ---------------------------------------------------------------------------------------------------
    def mul_fn(self, wa, wb):
        name = f"mul_{wa}x{wb}"
        if name not in self.funcs:
            self.funcs[name] = None          # reserve the place, so the order is: callees before callers is not needed
            f = Fn(name, [("a", f"[bool; {wa}]"), ("b", f"[bool; {wb}]")], f"[bool; {wa + wb}]")
            a, b = f.unpack("a", wa), f.unpack("b", wb)
            if wb > self.base and wa > (wb + 1) // 2:
                result = self.karatsuba(f, a, b)
            else:
                result = self.schoolbook(f, a, b)
            self.add_function(f, arr(result))
        return name

    def sqr_fn(self, w):
        name = f"sqr_{w}"
        if name not in self.funcs:
            self.funcs[name] = None
            f = Fn(name, [("a", f"[bool; {w}]")], f"[bool; {2 * w}]")
            a = f.unpack("a", w)
            if w > self.base:
                result = self.karatsuba_square(f, a)
            else:
                result = self.schoolbook_square(f, a)
            self.add_function(f, arr(result))
        return name

    def product(self, f, xs, ys):
        # xs * ys as bits; a square if both are the same operand
        if xs == ys:
            name = self.sqr_fn(len(xs))
            call = f"{name}({arr(xs)})"
        else:
            if len(xs) > len(ys):
                xs, ys = ys, xs
            name = self.mul_fn(len(xs), len(ys))
            call = f"{name}({arr(xs)}, {arr(ys)})"
        width = len(xs) + len(ys)
        result = f.let(call)
        return f.unpack(result, width)

    def schoolbook(self, f, a, b):
        # row j = a AND b_j, added at position j; the carry of a row goes into a fresh top bit (no carry chains)
        wa, wb = len(a), len(b)
        acc = [f.and_(a[i], b[0]) for i in range(wa)] + [FALSE] * wb
        for j in range(1, wb):
            carry = FALSE
            for i in range(wa):
                acc[i + j], carry = f.full_add(acc[i + j], f.and_(a[i], b[j]), carry)
            acc[wa + j] = carry
        return acc

    def schoolbook_square(self, f, a):
        # a_i a_j for i < j counts twice (position i + j + 1), a_i a_i = a_i (position 2i): about half the products
        # of a multiplication. Row i (positions 2i+2 .. i+w) is added in order, so its carry goes into a fresh bit
        w = len(a)
        acc = [FALSE] * (2 * w)
        for i in range(w - 1):
            row = [f.and_(a[i], a[j]) for j in range(i + 1, w)]
            start = 2 * i + 2
            carry = FALSE
            for k, bit in enumerate(row):
                acc[start + k], carry = f.full_add(acc[start + k], bit, carry)
            if start + len(row) < 2 * w:
                acc[start + len(row)] = carry
        diagonal = [FALSE] * (2 * w)
        for i in range(w):
            diagonal[2 * i] = a[i]
        return f.add(acc, diagonal, 2 * w)

    def karatsuba(self, f, a, b):
        # a = a0 + a1 2^h, b = b0 + b1 2^h: a b = z0 + z1 2^h + z2 2^2h with z0 = a0 b0, z2 = a1 b1,
        # z1 = (a0 + a1)(b0 + b1) - z0 - z2 (never negative): 3 half-size products instead of 4
        wa, wb = len(a), len(b)
        h = (wb + 1) // 2
        a0, a1, b0, b1 = a[:h], a[h:], b[:h], b[h:]
        z0 = self.product(f, a0, b0)
        z2 = self.product(f, a1, b1)
        sa = f.add(a0, a1, h + 1)
        sb = f.add(b0, b1, h + 1)
        z1 = self.product(f, sa, sb)
        width = 2 * h + 2
        z1 = f.sub(f.sub(z1, z0, width), z2, width)
        low = pad(z0, 2 * h) + pad(z2, wa + wb - 2 * h)
        top = f.add(low[h:], z1, wa + wb - h)
        return low[:h] + top

    def karatsuba_square(self, f, a):
        w = len(a)
        h = (w + 1) // 2
        a0, a1 = a[:h], a[h:]
        z0 = self.product(f, a0, a0)
        z2 = self.product(f, a1, a1)
        s = f.add(a0, a1, h + 1)
        z1 = self.product(f, s, s)
        width = 2 * h + 2
        z1 = f.sub(f.sub(z1, z0, width), z2, width)
        low = pad(z0, 2 * h) + pad(z2, 2 * w - 2 * h)
        top = f.add(low[h:], z1, 2 * w - h)
        return low[:h] + top


class Gen(Products):
    # collects the Garble functions of ECDSA on one curve
    def __init__(self, curve, karatsuba_base=24):
        super().__init__(karatsuba_base)
        self.curve = curve
        self.lay = adv.Layout(curve)
        self.B, self.NB = self.lay.B, self.lay.NB
        self.tag = curve.name.replace("-", "").lower()

    # --- equations ------------------------------------------------------------------------------------------------
    def operand(self, f, op, values, m):
        if isinstance(op, tuple):
            x, y = values[op[1]], values[op[2]]
            width = (2 ** len(x) - 1 + 2 * m).bit_length()
            return f.sub(f.add(x, const_bits(2 * m, width), width), y, width)
        return values[op]

    def check(self, f, identity, values, q, widths):
        # S - q * M == 0 for one equation (ecdsa_advice.Identity), computed modulo 2^W
        m = adv.modulus(self.curve, identity)
        qw, width = adv.layout(identity, widths, m, qw=len(q))
        terms = sorted(identity.terms, key=lambda t: t[0] < 0)        # positive terms first
        acc = [FALSE] * width
        for coef, a, b in terms:
            if a is None:
                acc = f.add(acc, const_bits(coef, width), width)
                continue
            x = self.operand(f, a, values, m)
            term = x if b is None else self.product(f, x, self.operand(f, b, values, m))
            term = pad(term, width)
            if abs(coef) == 2:
                term = [FALSE] + term[:-1]
            elif abs(coef) == 3:
                term = f.add(term, [FALSE] + term[:-1], width)
            acc = f.add(acc, term, width) if coef > 0 else f.sub(acc, term, width)
        q_ext = list(q) + [q[-1]] * (width - len(q))                  # sign extension
        for position, digit in naf(m):
            shifted = [FALSE] * position + q_ext[:width - position]
            acc = f.sub(acc, shifted, width) if digit > 0 else f.add(acc, shifted, width)
        return f.is_zero(acc)

    # --- types ------------------------------------------------------------------------------------------------------
    def field_type(self):
        return f"[bool; {self.B}]"

    def step_type(self):
        q = f"[bool; {self.lay.step_qw}]"
        return f"({self.field_type()}, {self.field_type()}, {self.field_type()}, {q}, {q}, {q})"

    def scalar_type(self):
        s = f"[bool; {self.NB}]"
        qs = ", ".join(f"[bool; {w}]" for w in self.lay.scalar_qw)
        return f"({s}, {s}, {s}, {qs})"

    def point_type(self):
        return f"({self.field_type()}, {self.field_type()})"

    # --- the step functions ---------------------------------------------------------------------------------------
    def unpack_step(self, f):
        f.raw("let (lam, x3, y3, q1, q2, q3) = st;")
        lam, x3, y3 = f.unpack("lam", self.B), f.unpack("x3", self.B), f.unpack("y3", self.B)
        qw = self.lay.step_qw
        qs = [f.unpack(f"q{i}", qw) for i in (1, 2, 3)]
        return lam, x3, y3, qs

    def add_fn(self):
        # P3 = P1 + P2: the 3 equations, x3 < p (so the next step's x1 != x2 check can't be fooled with x + p),
        # and x1 != x2 (the only case where the formula is wrong)
        name = f"ec_add_{self.tag}"
        if name in self.funcs:
            return name
        ft = self.field_type()
        f = Fn(name, [("x1", ft), ("y1", ft), ("x2", ft), ("y2", ft), ("st", self.step_type())],
               f"({ft}, {ft}, bool)")
        values = {"x1": f.unpack("x1", self.B), "y1": f.unpack("y1", self.B),
                  "x2": f.unpack("x2", self.B), "y2": f.unpack("y2", self.B)}
        lam, x3, y3, qs = self.unpack_step(f)
        values.update({"lam": lam, "x3": x3, "y3": y3})
        oks = [self.check(f, i, values, q, self.lay.fw) for i, q in zip(adv.point_add_identities(), qs)]
        oks.append(f.less_than_const(x3, self.curve.p))
        oks.append(f.not_(f.equal(values["x1"], values["x2"])))
        self.funcs[name] = f.source(f"(x3, y3, {f.and_all(oks)})")
        return name

    def dbl_fn(self):
        name = f"ec_dbl_{self.tag}"
        if name in self.funcs:
            return name
        ft = self.field_type()
        f = Fn(name, [("x1", ft), ("y1", ft), ("st", self.step_type())], f"({ft}, {ft}, bool)")
        values = {"x1": f.unpack("x1", self.B), "y1": f.unpack("y1", self.B)}
        lam, x3, y3, qs = self.unpack_step(f)
        values.update({"lam": lam, "x3": x3, "y3": y3})
        oks = [self.check(f, i, values, q, self.lay.fw) for i, q in zip(adv.point_double_identities(self.curve), qs)]
        oks.append(f.less_than_const(x3, self.curve.p))
        self.funcs[name] = f.source(f"(x3, y3, {f.and_all(oks)})")
        return name

    def scalars_fn(self):
        # w = s^-1, u1 = z w, u2 = r w mod n; r and s in [1, n-1] (s != 0 follows from s w = 1)
        name = f"ec_scalars_{self.tag}"
        if name in self.funcs:
            return name
        st = f"[bool; {self.NB}]"
        f = Fn(name, [("z", st), ("r", st), ("s", st), ("sc", self.scalar_type())], "bool")
        f.raw("let (w, u1, u2, q1, q2, q3) = sc;")
        values = {n: f.unpack(n, self.NB) for n in ["z", "r", "s", "w", "u1", "u2"]}
        qs = [f.unpack(f"q{i + 1}", w) for i, w in enumerate(self.lay.scalar_qw)]
        oks = [self.check(f, i, values, q, self.lay.sw) for i, q in zip(self.lay.scalar, qs)]
        oks.append(f.less_than_const(values["r"], self.curve.n))
        oks.append(f.less_than_const(values["s"], self.curve.n))
        oks.append(f.not_(f.is_zero(values["r"])))
        self.funcs[name] = f.source(f.and_all(oks))
        return name

    def final_fn(self):
        # x(R) mod n == r: x < p < 2n, so x mod n is x or x - n, i.e. x == r or x == r + n
        name = f"ec_final_{self.tag}"
        if name in self.funcs:
            return name
        f = Fn(name, [("x", self.field_type()), ("r", f"[bool; {self.NB}]")], "bool")
        x, r = f.unpack("x", self.B), f.unpack("r", self.NB)
        width = max(self.B, self.NB) + 1
        r_plus_n = f.add(r, const_bits(self.curve.n, width), width)
        result = f.or_(f.equal(x, r), f.equal(pad(x, width), r_plus_n))
        self.funcs[name] = f.source(result)
        return name

    # --- table lookups --------------------------------------------------------------------------------------------
    def select_tree(self, f, leaves, select):
        # leaves[c] for the number c given by the select bits (lowest first), one multiplexer per inner node
        level = list(leaves)
        for s in select:
            if len(level) % 2:
                level.append(level[-1])
            level = [f.mux(s, level[i], level[i + 1]) for i in range(0, len(level), 2)]
        return level[0]

    def comb_fn(self, label, j, table, w):
        # lookup in the constant table j: the entries are constants, so the first level of multiplexers is free
        name = f"ec_comb_{label}_{self.tag}_w{w}_{j}"
        if name in self.funcs:
            return name
        ft = self.field_type()
        f = Fn(name, [("d", f"[bool; {w}]")], f"({ft}, {ft})")
        select = f.unpack("d", w)
        out = []
        for coord in (0, 1):
            for bit in range(self.B):
                leaves = [TRUE if (point[coord] >> bit) & 1 else FALSE for point in table]
                out.append(self.select_tree(f, leaves, select))
        self.funcs[name] = f.source(f"({arr(out[:self.B])}, {arr(out[self.B:])})")
        return name

    def select_fn(self, w, d_point):
        # lookup in the table T[0] = D (constant), T[1..2^w - 1] (computed in the circuit from the secret key)
        name = f"ec_select_{self.tag}_{w}"
        if name in self.funcs:
            return name
        ft = self.field_type()
        f = Fn(name, [("t", f"[{self.point_type()}; {2 ** w - 1}]"), ("d", f"[bool; {w}]")], f"({ft}, {ft})")
        select = f.unpack("d", w)
        xs = [const_bits(d_point[0], self.B)]
        ys = [const_bits(d_point[1], self.B)]
        for k in range(2 ** w - 1):
            f.raw(f"let (tx{k}, ty{k}) = t[{k}usize];")
            xs.append(f.unpack(f"tx{k}", self.B))
            ys.append(f.unpack(f"ty{k}", self.B))
        out_x = [self.select_tree(f, [x[i] for x in xs], select) for i in range(self.B)]
        out_y = [self.select_tree(f, [y[i] for y in ys], select) for i in range(self.B)]
        self.funcs[name] = f.source(f"({arr(out_x)}, {arr(out_y)})")
        return name

    # --- whole verifications ----------------------------------------------------------------------------------------
    def window_bits(self, scalar, start, length, w):
        return "[" + ", ".join([f"{scalar}[{start + i}usize]" for i in range(length)] + [FALSE] * (w - length)) + "]"

    def comb_sum(self, lines, oks, label, tables, scalar, w, steps, step_index, acc):
        # the sum of tables[j][digit j]: lookups and checked additions; returns the accumulator and the next step
        add = self.add_fn()
        for j, (start, length) in enumerate(adv.windows(self.NB, w)):
            fn = self.comb_fn(label, j, tables[j], w)
            lines.append(f"let ({label}{j}x, {label}{j}y) = {fn}({self.window_bits(scalar, start, length, w)});")
            if acc is None:
                acc = (f"{label}{j}x", f"{label}{j}y")
                continue
            k = step_index
            lines.append(f"let (c{k}x, c{k}y, ok_c{k}) = {add}({acc[0]}, {acc[1]}, {label}{j}x, {label}{j}y, "
                         f"{steps}[{k}usize]);")
            oks.append(f"ok_c{k}")
            acc = (f"c{k}x", f"c{k}y")
            step_index += 1
        return acc, step_index

    def body(self, name, params, lines, oks):
        joined = " & ".join(oks)
        text = "\n".join("    " + line for line in lines)
        param_text = ", ".join(f"{n}: {t}" for n, t in params)
        return f"fn {name}({param_text}) -> bool {{\n{text}\n    {joined}\n}}\n"

    def var_fn(self, consts):
        # ECDSA with a public key (qx, qy) that is an input of the circuit, not a constant: table T[k] = k Q + D
        # (2^w - 1 additions), u2 Q from the top window down (w doublings + 1 addition per window), u1 G from the comb
        # tables of G, then R = u2 Q + u1 G + correction. Used for the device key (a secret of the wallet, taken from
        # the credential) and for the issuer key (a public value of the relying party). There is no on-curve check of
        # the key: the device key comes from an issued credential (check 2), the issuer key is checked by the wallet
        # against the trusted list.                                                               -> ecdsa_<curve>
        name = f"ecdsa_{self.tag}"
        wv, wf = consts.wv, consts.wf
        vwin = adv.windows(self.NB, wv)
        st = f"[bool; {self.NB}]"
        step = self.step_type()
        ft = self.field_type()
        params = ([("z", st), ("qx", ft), ("qy", ft), ("r", st), ("s", st), ("sc", self.scalar_type())]
                  + [("table", f"[{step}; {2 ** wv - 1}]"), ("windows", f"[[{step}; {wv + 1}]; {len(vwin) - 1}]"),
                     ("comb", f"[{step}; {len(adv.windows(self.NB, wf)) - 1}]"), ("fin", f"[{step}; 2]")])
        add, dbl = self.add_fn(), self.dbl_fn()
        lines = ["let (w, u1, u2, sq1, sq2, sq3) = sc;"]
        oks = [f"{self.scalars_fn()}(z, r, s, sc)"]
        dx, dy = arr(const_bits(consts.d_var[0], self.B)), arr(const_bits(consts.d_var[1], self.B))
        prev = (dx, dy)
        for k in range(2 ** wv - 1):
            lines.append(f"let (t{k}x, t{k}y, ok_t{k}) = {add}({prev[0]}, {prev[1]}, qx, qy, table[{k}usize]);")
            oks.append(f"ok_t{k}")
            prev = (f"t{k}x", f"t{k}y")
        entries = "[" + ", ".join(f"(t{k}x, t{k}y)" for k in range(2 ** wv - 1)) + "]"
        select = self.select_fn(wv, consts.d_var)
        start, length = vwin[-1]
        lines.append(f"let tab = {entries};")
        lines.append(f"let (a0x, a0y) = {select}(tab, {self.window_bits('u2', start, length, wv)});")
        acc = ("a0x", "a0y")
        for i, (start, length) in enumerate(reversed(vwin[:-1])):
            lines.append(f"let win{i} = windows[{i}usize];")
            for k in range(wv):
                lines.append(f"let (d{i}_{k}x, d{i}_{k}y, ok_d{i}_{k}) = {dbl}({acc[0]}, {acc[1]}, win{i}[{k}usize]);")
                oks.append(f"ok_d{i}_{k}")
                acc = (f"d{i}_{k}x", f"d{i}_{k}y")
            lines.append(f"let (e{i}x, e{i}y) = {select}(tab, {self.window_bits('u2', start, length, wv)});")
            lines.append(f"let (a{i + 1}x, a{i + 1}y, ok_a{i}) = {add}({acc[0]}, {acc[1]}, e{i}x, e{i}y, "
                         f"win{i}[{wv}usize]);")
            oks.append(f"ok_a{i}")
            acc = (f"a{i + 1}x", f"a{i + 1}y")
        acc_g, _ = self.comb_sum(lines, oks, "g", consts.g_tables, "u1", wf, "comb", 0, None)
        lines.append(f"let (sx, sy, ok_s) = {add}({acc[0]}, {acc[1]}, {acc_g[0]}, {acc_g[1]}, fin[0usize]);")
        cx, cy = arr(const_bits(consts.var_correction[0], self.B)), arr(const_bits(consts.var_correction[1], self.B))
        lines.append(f"let (rx, ry, ok_r) = {add}(sx, sy, {cx}, {cy}, fin[1usize]);")
        oks += ["ok_s", "ok_r", f"{self.final_fn()}(rx, r)"]
        self.funcs[name] = self.body(name, params, lines, oks)
        return name


# --- the wallet's literals for these functions ---------------------------------------------------------------------

def step_literal(lay, step):
    import lit
    q = ", ".join(lit.signed_bits(x, lay.step_qw) for x in step.q)
    return f"({lit.bits(step.lam, lay.B)}, {lit.bits(step.x3, lay.B)}, {lit.bits(step.y3, lay.B)}, {q})"


def scalar_literal(lay, sc):
    import lit
    qs = ", ".join(lit.signed_bits(x, w) for x, w in zip(sc["q"], lay.scalar_qw))
    return f"({lit.bits(sc['w'], lay.NB)}, {lit.bits(sc['u1'], lay.NB)}, {lit.bits(sc['u2'], lay.NB)}, {qs})"


def steps_literal(lay, steps):
    return "[" + ", ".join(step_literal(lay, s) for s in steps) + "]"


def var_literal(lay, trace, rs=True):
    # (r, s, scalars, table, windows, comb, final) for ecdsa_<curve>; without r and s if the circuit gets them
    # elsewhere (rs = False)
    import lit
    windows = "[" + ", ".join(steps_literal(lay, w) for w in trace["windows"]) + "]"
    parts = [lit.bits(trace['r'], lay.NB), lit.bits(trace['s'], lay.NB)] if rs else []
    parts.append(scalar_literal(lay, trace['scalar']))
    parts += [steps_literal(lay, trace['table']), windows, steps_literal(lay, trace['comb']),
              steps_literal(lay, trace['final'])]
    return "(" + ", ".join(parts) + ")"


def var_wallet_type(gen, consts, rs=True):
    # the wallet's input of ecdsa_<curve> (the order of var_literal)
    st = f"[bool; {gen.NB}]"
    step = gen.step_type()
    vwin = len(adv.windows(gen.NB, consts.wv))
    return ("(" + (f"{st}, {st}, " if rs else "") + f"{gen.scalar_type()}, "
            + f"[{step}; {2 ** consts.wv - 1}], [[{step}; {consts.wv + 1}]; {vwin - 1}], "
            f"[{step}; {len(adv.windows(gen.NB, consts.wf)) - 1}], [{step}; 2])")
