# Block "accumulator": check 4 with the RSA accumulator of Camenisch and Lysyanskaya (thesis 6.3). The revocation
# manager accumulates the primes of the valid credentials, acc = g^(product of the primes) mod n, and publishes acc;
# the wallet holds a witness w with w^e == acc mod n, where e is its prime: the revocation handle of its credential.
# e and w stay hidden, so the check runs in the circuit, and e comes from the credential (the shared values). Every
# bit of e costs one squaring and one multiplication, each followed by a reduction modulo n (with advice).
#
# The circuit (py/gen_accumulator.py) works for n of any size, from small test sizes up to the real 3072 bits: n, acc,
# w and the advice are [bool; rsa_bits]; square-and-multiply, the wallet inputs the remainders and quotients, the
# circuit checks them. It is compiled and run where it fits into the RAM; above that its AND gates are counted from the
# generated code.

import secrets
from math import gcd

import ec
import gen_accumulator as gacc
import lit
import runner
from blocks import RevocationBlock, register

# above this many valid credentials their primes are not generated: a random exponent stands for the product of the
# other primes (the circuit only sees n, acc, w and e; the same idea as the random paths of the trees)
BUILD_LIMIT = 2 ** 16

_KEYS = {}


def random_prime(bits, top_two=False):
    # a random prime of exactly `bits` bits (Miller-Rabin); top_two: the two highest bits set, so that the product of
    # two of them has exactly 2 * bits bits
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if top_two:
            candidate |= 1 << (bits - 2)
        if ec.is_probable_prime(candidate):
            return candidate


@register
class AccumulatorBlock(RevocationBlock):
    id = "accumulator"
    title = "check 4, RSA accumulator (6.3): w^e == acc mod n for the prime e of the credential"

    def __init__(self, params):
        super().__init__(params)
        self.n_bits = params["rsa_bits"]
        self.e_bits = params["e_bits"]
        self._gen = None

    @property
    def gen(self):
        # the generator of the bignum circuit, made on first use (at 3072 bits writing the code takes a while)
        if self._gen is None:
            self._gen = gacc.AccGen(self.n_bits, self.e_bits)
        return self._gen

    def sizes(self):
        return {"n": self.n_bits, "e": self.e_bits}

    def rp_type(self):
        return self.gen.rp_type()

    def wallet_type(self):
        return self.gen.wallet_type()

    def functions(self):
        return self.gen.functions()

    # --- the issuer and the wallets -----------------------------------------------------------------------------------
    def prime_of(self, handle):
        return gacc.prime_of(handle, self.e_bits)

    def assign_handles(self, world):
        # the handle is the credential's prime e (random, e_bits bits; for 33 bits e - 2^32, see gen_accumulator.py)
        self.key = self.setup_key()
        used = set(self.key[:2])
        for wallet in world.wallets.values():
            e = random_prime(self.e_bits)
            while e in used:
                e = random_prime(self.e_bits)
            used.add(e)
            wallet.handle = gacc.handle_of(e, self.e_bits)

    def setup_key(self):
        # n = p * q with two random primes of half the size (n has exactly rsa_bits bits), g a random square mod n.
        # One key per size and run (generating two 1536-bit primes takes about a second)
        if self.n_bits not in _KEYS:
            half = self.n_bits // 2
            p = random_prime(half, top_two=True)
            q = random_prime(self.n_bits - half, top_two=True)
            while q == p:
                q = random_prime(self.n_bits - half, top_two=True)
            n = p * q
            while True:
                r = secrets.randbelow(n - 2) + 2
                if gcd(r, n) == 1:
                    break
            _KEYS[self.n_bits] = (p, q, n, pow(r, 2, n))
        return _KEYS[self.n_bits]

    def setup(self, world):
        # the accumulated set: the valid wallets' primes and the other valid credentials' primes. Up to BUILD_LIMIT
        # (and as far as the e_bits-bit primes go) the others are real random primes, above that a random exponent
        # stands for their product. The issuer knows phi(n), so every exponent is reduced mod phi(n).
        # The revoked wallet keeps the witness it had before its revocation.
        p, q, n, g = self.key
        phi = (p - 1) * (q - 1)
        wallets = list(world.wallets.values())
        revoked = {h.name for h in self.revoked_wallets(world)}
        valid = [h for h in wallets if h.name not in revoked]
        primes = {h.name: self.prime_of(h.handle) for h in wallets}
        others = self.p["valid"] - len(valid)
        if self.p["valid"] <= BUILD_LIMIT:
            used = {p, q} | set(primes.values())
            target = min(others, 2 ** (self.e_bits - 1) // (self.e_bits * 2) - len(wallets))
            product = 1
            count = 0
            while count < max(0, target):
                e = random_prime(self.e_bits)
                if e not in used:
                    used.add(e)
                    product = product * e % phi
                    count += 1
        else:
            product = secrets.randbelow(phi - 1) + 1
        exponent = product
        for h in valid:
            exponent = exponent * primes[h.name] % phi
        world.accumulator = (n, pow(g, exponent, n))
        for h in wallets:
            if h.name in revoked:
                # its witness from before the revocation: the product of all the valid ones
                w_exponent = exponent
            else:
                w_exponent = product
                for other in valid:
                    if other is not h:
                        w_exponent = w_exponent * primes[other.name] % phi
            h.data["accumulator"] = pow(g, w_exponent, n)

    # --- the inputs -----------------------------------------------------------------------------------------------
    def rp_literal(self, world):
        n, acc = world.accumulator
        return f"({lit.bits(n, self.n_bits)}, {lit.bits(acc, self.n_bits)})"

    def trace(self, world, wallet):
        n, acc = world.accumulator
        return gacc.trace(n, self.prime_of(wallet.shown().handle), wallet.data["accumulator"], self.e_bits)

    def wallet_literal(self, world, wallet):
        rounds, _ = self.trace(world, wallet)
        return gacc.literal(self.n_bits, wallet.data["accumulator"], rounds)

    def revoked_cases(self, world, wallet):
        # after the revocation no witness exists for its prime; it keeps the one from before
        return [("its witness from before the revocation", self.wallet_literal(world, wallet))]

    def expected(self, world, wallet):
        n, acc = world.accumulator
        return pow(wallet.data["accumulator"], self.prime_of(wallet.shown().handle), n) == acc

    # --- sizes ------------------------------------------------------------------------------------------------------
    def estimate(self):
        model = self.gen.model()
        return {"and": model["and"], "gates": model["gates"], "bytes_per_gate": runner.BYTES_PER_GATE_BIGNUM}

    def analytic(self):
        model = self.gen.model()
        return {**model, "source": f"counted from the generated code (n = {self.n_bits} bits, e = {self.e_bits} "
                                   f"bits: every AND of the straight-line code, x the calls), checked against "
                                   f"compiled circuits at smaller n"}
