# Writes the Garble code of the RSA accumulator check (block accumulator) for a modulus n
# of any size, up to the real 3072 bits.
#
# Garble has no integers above u64, so every big number is a [bool; b] (b = rsa_bits), lowest bit first, the same
# data structure as the 256-bit numbers of the ECDSA blocks, and the arithmetic is straight-line bit code written with
# py/gen_ecdsa.py (Fn: adders with 1 AND gate per bit; Products: Karatsuba products as functions of their own).
#
# What the circuit checks: w^e == acc (mod n). e is the wallet's prime (its revocation handle, signed by the issuer in
# the credential), w its witness, (n, acc) the issuer's public modulus and accumulator value (relying party input).
# Square-and-multiply over the bits of e from the top. The top bit of an e_bits-bit prime is always 1, so x starts at
# w and every further bit of e is one round:
#     t  = x^2 mod n               checked as   x * x == q1 * n + t    and  t  < n
#     m  = bit ? w : 1
#     x' = t * m mod n             checked as   t * m == q2 * n + x'   and  x' < n
# and at the end x == acc. The wallet knows w and e, so it inputs t, q1, x', q2 of every round as advice (like the
# slopes and quotients of the ECDSA blocks, py/ecdsa_advice.py): the circuit only multiplies, adds and compares, it
# never divides. Sound: both sides of every equation are below 2^(2b+1) and computed exactly (nothing wraps around),
# and t, x' < n makes the remainder unique, so any wrong advice value makes an equation fail.
#
# The bits of e come from the handle (u32): for e_bits <= 32 the handle is e itself; for e_bits = 33 (more than the
# 98 million 32-bit primes, the 100M scenario) it is e - 2^32 (the implicit top bit), so it still fits the 4 bytes of
# the credential. Round k uses bit (e_bits - 2 - k) of the handle; e_bits > 33 would not fit. For e_bits <= 32 the
# circuit also checks that bit e_bits - 1 of the handle is 1 and no higher bit is set, so e is exactly the handle.
#
# The Garble functions it writes (b = bits of n, R = e_bits - 1 rounds):
#   mul_<b>x<b>, sqr_<b>, ...              products (py/gen_ecdsa.py)
#   acc_sqrmod_<b>(a, n, q, r)             a * a == q * n + r  and  r < n
#   acc_mulmod_<b>(a, c, n, q, r)          a * c == q * n + r  and  r < n
#   acc_round_<b>(x, w, n, bit, advice)    one round: (x', ok)
#   check_accumulator(handle, v, own)  all R rounds, then x == acc
# Products.gates() counts the AND / XOR / NOT gates of the code as written: for sizes that can't be compiled (3072
# bits) that is the analytic count, checked against compiled circuits at the sizes that fit.

from gen_ecdsa import TRUE, Fn, Products, arr

MAX_E_BITS = 33


def prime_of(handle, e_bits):
    # the prime e that a handle stands for
    return handle + 2 ** 32 if e_bits == 33 else handle


def handle_of(e, e_bits):
    return e - 2 ** 32 if e_bits == 33 else e


def trace(n, e, w, e_bits):
    # the wallet's advice: (t, q1, x', q2) of every round, and the final x (= w^e mod n for an honest w < n)
    rounds = []
    x = w
    for k in range(e_bits - 1):
        bit = (e >> (e_bits - 2 - k)) & 1
        square = x * x
        t, q1 = square % n, square // n
        product = t * (w if bit else 1)
        x, q2 = product % n, product // n
        rounds.append((t, q1, x, q2))
    return rounds, x


class AccGen(Products):
    def __init__(self, n_bits, e_bits):
        super().__init__()
        if not 2 <= e_bits <= MAX_E_BITS:
            raise SystemExit(f"e_bits must be 2 to {MAX_E_BITS} (the handle in the credential has 4 bytes), "
                             f"got {e_bits}")
        self.b, self.e_bits, self.rounds = n_bits, e_bits, e_bits - 1
        self.check = self.check_fn()

    # --- types ----------------------------------------------------------------------------------------------------
    def num(self):
        return f"[bool; {self.b}]"

    def advice_type(self):
        # (t, q1, x', q2) of one round
        return "(" + ", ".join([self.num()] * 4) + ")"

    def rp_type(self):
        # (n, acc)
        return f"({self.num()}, {self.num()})"

    def wallet_type(self):
        # (w, the advice of every round)
        return f"({self.num()}, [{self.advice_type()}; {self.rounds}])"

    # --- functions --------------------------------------------------------------------------------------------------
    def modmul_fn(self, square):
        # a * c == q * n + r and r < n: the product (2b bits) against q * n + r (2b + 1 bits), exactly
        b = self.b
        name = f"acc_sqrmod_{b}" if square else f"acc_mulmod_{b}"
        if name in self.funcs:
            return name
        params = [("a", self.num())] + ([] if square else [("c", self.num())])
        params += [("n", self.num()), ("q", self.num()), ("r", self.num())]
        f = Fn(name, params, "bool")
        a = f.unpack("a", b)
        c = a if square else f.unpack("c", b)
        n, q, r = f.unpack("n", b), f.unpack("q", b), f.unpack("r", b)
        left = self.product(f, a, c)
        right = f.add(self.product(f, q, n), r, 2 * b + 1)
        return self.add_function(f, f.and_(f.equal(left, right), f.less_than(r, n)))

    def round_fn(self):
        b = self.b
        name = f"acc_round_{b}"
        if name in self.funcs:
            return name
        f = Fn(name, [("x", self.num()), ("w", self.num()), ("n", self.num()), ("bit", "bool"),
                      ("adv", self.advice_type())], f"({self.num()}, bool)")
        f.raw("let (t, q1, xn, q2) = adv;")
        square, multiply = self.modmul_fn(True), self.modmul_fn(False)
        ok_square = f.let(f"{square}(x, n, q1, t)")
        # m = bit ? w : 1, one AND gate per bit
        w = f.unpack("w", b)
        m = [f.mux("bit", TRUE, w[0])] + [f.and_("bit", w[i]) for i in range(1, b)]
        ok_multiply = f.let(f"{multiply}(t, {arr(m)}, n, q2, xn)")
        return self.add_function(f, f"(xn, {f.and_(ok_square, ok_multiply)})")

    def check_fn(self):
        b, rounds = self.b, self.rounds
        f = Fn("check_accumulator", [("handle", "u32"), ("v", self.rp_type()), ("own", self.wallet_type())],
               "bool")
        f.raw("let (n, acc) = v;")
        f.raw("let (w, rounds) = own;")
        round_fn = self.round_fn()
        x = "w"
        oks = []
        for k in range(rounds):
            # bit (e_bits - 2 - k) of e = of the handle (the top bit of e is the implicit 1): wiring, no gate
            bit = f.let(f"((handle >> {rounds - 1 - k}u8) & 1u32) == 1u32")
            f.raw(f"let (x{k + 1}, ok{k}) = {round_fn}({x}, w, n, {bit}, rounds[{k}usize]);", calls=[round_fn])
            x = f"x{k + 1}"
            oks.append(f"ok{k}")
        final = f.equal(f.unpack(x, b), f.unpack("acc", b))
        if self.e_bits <= 32:
            # e = the handle: its top bit (e_bits - 1) must be 1 and no bit above it set, so that the e_bits - 1 rounds
            # (with the implicit top bit) compute exactly w^handle. (For e_bits = 33 the handle is e - 2^32: every
            # handle is valid.)
            top = [f.let(f"((handle >> {i}u8) & 1u32) == 1u32") for i in range(self.e_bits - 1, 32)]
            oks.append(f.and_all([top[0]] + [f.not_(t) for t in top[1:]]))
        return self.add_function(f, f.and_all(oks + [final]))

    def model(self, name=None):
        # the gates of check_accumulator (or another function) as written: {"and", "xor", "not", "gates"}
        ands, xors, nots = self.gates(name or self.check)
        return {"and": ands, "xor": xors, "not": nots, "gates": ands + xors + nots}

    def round_program(self):
        # one round alone as a whole program (to check the count of a round at sizes whose whole circuit doesn't fit)
        name = self.round_fn()
        funcs = "\n".join(src for fn, src in self.functions() if fn != self.check)
        n = self.num()
        return (f"{funcs}\npub fn main(v: (), h: ({n}, {n}, {n}, bool, {self.advice_type()})) -> ({n}, bool) {{\n"
                f"    let (x, w, n, bit, adv) = h;\n    {name}(x, w, n, bit, adv)\n}}\n")


def literal(lay_bits, w, rounds):
    # the wallet's own input: (w, [(t, q1, x', q2), ...])
    import lit
    parts = ["(" + ", ".join(lit.bits(v, lay_bits) for v in rnd) + ")" for rnd in rounds]
    return f"({lit.bits(w, lay_bits)}, [{', '.join(parts)}])"
