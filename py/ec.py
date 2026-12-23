# Elliptic curves y^2 = x^3 + a x + b over F_p with prime order n (cofactor 1), ECDSA (FIPS 186-5), and the
# toy curves of the fast presets. Plain Python integers, affine points, None = the point at infinity.
# The advice for the circuits (slopes, quotients, ...) is computed in py/ecdsa_advice.py from these functions.

import hashlib
import math
import secrets
from dataclasses import dataclass


@dataclass(frozen=True)
class Curve:
    name: str
    p: int
    a: int        # as a small signed number where possible (-3 for all curves here)
    b: int
    n: int        # the (prime) order of the group
    gx: int
    gy: int

    @property
    def bits(self):
        # bits of a field element (= bits of n for all curves here)
        return self.p.bit_length()

    @property
    def n_bits(self):
        return self.n.bit_length()

    @property
    def g(self):
        return (self.gx, self.gy)

    @property
    def byte_len(self):
        return (self.bits + 7) // 8


# NIST P-256 (NIST SP 800-186 / SEC 2 secp256r1)
P256 = Curve(
    name="P-256",
    p=0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff,
    a=-3,
    b=0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
    n=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
    gx=0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
    gy=0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5,
)

# Toy curves for the fast presets, found by find_toy_curve(bits, seed) below (prime order, a = -3, p = 3 mod 4).
# NOT secure (a 32-bit discrete logarithm takes seconds); they only give the circuits the same shape as P-256.
TOY_CURVES = {}


def register_toy(curve):
    TOY_CURVES[curve.name] = curve
    return curve


TOY32 = register_toy(Curve("toy32", p=4294960211, a=-3, b=19, n=4294904261, gx=2, gy=251941691))
TOY48 = register_toy(Curve("toy48", p=281474976703523, a=-3, b=108, n=281474970239459, gx=1, gy=52425671934653))
TOY64 = register_toy(Curve("toy64", p=18446744073709544539, a=-3, b=86, n=18446744068407221773, gx=1,
                           gy=8464747975339154147))


CURVES = {"P-256": P256}


def get_curve(name):
    if name in CURVES:
        return CURVES[name]
    if name in TOY_CURVES:
        return TOY_CURVES[name]
    raise SystemExit(f"unknown curve {name!r}: {sorted(list(CURVES) + list(TOY_CURVES))}")


# --- field and point arithmetic ------------------------------------------------------------------------------------

def inv(x, m):
    return pow(x, -1, m)


def is_on_curve(curve, point):
    if point is None:
        return True
    x, y = point
    return (y * y - (x * x * x + curve.a * x + curve.b)) % curve.p == 0


def neg(curve, point):
    if point is None:
        return None
    return (point[0], (-point[1]) % curve.p)


def add(curve, p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % curve.p == 0:
            return None
        return double(curve, p1)
    lam = (y2 - y1) * inv(x2 - x1, curve.p) % curve.p
    x3 = (lam * lam - x1 - x2) % curve.p
    return (x3, (lam * (x1 - x3) - y1) % curve.p)


def double(curve, point):
    if point is None:
        return None
    x, y = point
    if y == 0:
        return None
    lam = (3 * x * x + curve.a) * inv(2 * y, curve.p) % curve.p
    x3 = (lam * lam - 2 * x) % curve.p
    return (x3, (lam * (x - x3) - y) % curve.p)


def mul(curve, k, point):
    # double-and-add, from the top bit (only for setup and tests, not constant time)
    result = None
    for i in reversed(range(k.bit_length())):
        result = double(curve, result)
        if (k >> i) & 1:
            result = add(curve, result, point)
    return result


def sqrt_mod(x, p):
    # a square root mod p for p = 3 mod 4, or None
    r = pow(x, (p + 1) // 4, p)
    return r if r * r % p == x % p else None


def hash_to_curve(curve, label):
    # a fixed point nobody knows the discrete logarithm of (try-and-increment): x = SHA-256(label || counter) mod p
    counter = 0
    while True:
        h = hashlib.sha256(label + counter.to_bytes(4, "big")).digest()
        x = int.from_bytes(h, "big") % curve.p
        y = sqrt_mod((x * x * x + curve.a * x + curve.b) % curve.p, curve.p)
        if y is not None:
            # the even root, so the point doesn't depend on which root sqrt_mod finds
            if y % 2 == 1:
                y = curve.p - y
            return (x, y)
        counter += 1


# --- ECDSA (FIPS 186-5, 6.4) ----------------------------------------------------------------------------------------

def hash_to_z(curve, message):
    # z = the leftmost n_bits bits of SHA-256(message), as an integer (not reduced mod n)
    h = int.from_bytes(hashlib.sha256(message).digest(), "big")
    if curve.n_bits < 256:
        h >>= 256 - curve.n_bits
    return h


def keygen(curve):
    d = secrets.randbelow(curve.n - 1) + 1
    return d, mul(curve, d, curve.g)


def sign(curve, d, z, k=None):
    while True:
        k_used = k if k is not None else secrets.randbelow(curve.n - 1) + 1
        r_point = mul(curve, k_used, curve.g)
        r = r_point[0] % curve.n
        s = inv(k_used, curve.n) * (z + r * d) % curve.n
        if r != 0 and s != 0:
            return r, s
        if k is not None:
            raise ValueError("this k gives r = 0 or s = 0")


def verify(curve, q, z, r, s):
    if not (1 <= r < curve.n and 1 <= s < curve.n):
        return False
    w = inv(s, curve.n)
    point = add(curve, mul(curve, z * w % curve.n, curve.g), mul(curve, r * w % curve.n, q))
    return point is not None and point[0] % curve.n == r


# --- finding the toy curves ------------------------------------------------------------------------------------------

def is_probable_prime(n, rounds=40):
    # the Miller-Rabin test
    if n < 2:
        return False
    for small in [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]:
        if n % small == 0:
            return n == small
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def group_order_bsgs(curve_p, a, b, point):
    # the number of points, from a point P: the k in the Hasse interval [p + 1 - 2 sqrt(p), p + 1 + 2 sqrt(p)] with
    # k * P = O (baby-step giant-step). Unique if the order of P is larger than the interval.
    tmp = Curve("tmp", curve_p, a, b, 0, point[0], point[1])
    root = math.isqrt(curve_p) + 1
    low = curve_p + 1 - 2 * root
    width = 4 * root
    m = math.isqrt(width) + 1
    # baby steps: j * P for j = 0 .. m-1
    baby = {}
    current = None
    for j in range(m):
        baby[current] = j
        current = add(tmp, current, point)
    step = neg(tmp, mul(tmp, m, point))          # -m * P
    giant = neg(tmp, mul(tmp, low, point))         # -low * P: find low + i*m + j with (low + i m + j) P = O
    found = []
    for i in range(m + 1):
        # giant = -(low + i*m) * P; a baby step j with j*P = giant gives (low + i*m + j) * P = O
        if giant in baby:
            found.append(low + i * m + baby[giant])
        giant = add(tmp, giant, step)
    return found


def find_toy_curve(bits, seed):
    # a curve with a = -3, p = 3 mod 4 of exactly `bits` bits and prime order n of `bits` bits
    p = (2 ** bits - 1 - (seed * 1009)) | 3
    while True:
        p -= 4
        if p % 4 == 3 and is_probable_prime(p):
            break
    for b in range(seed, seed + 100000):
        tmp = Curve("tmp", p, -3, b, 0, 0, 0)
        if (4 * (-3) ** 3 + 27 * b * b) % p == 0:
            continue
        x = 1
        while True:
            y = sqrt_mod((x ** 3 - 3 * x + b) % p, p)
            if y is not None:
                break
            x += 1
        g = (x, y)
        orders = group_order_bsgs(p, -3, b, g)
        if len(orders) != 1:
            continue
        n = orders[0]
        if n.bit_length() == bits and n != p and is_probable_prime(n) and mul(tmp, n, g) is None:
            return Curve(f"toy{bits}", p, -3, b, n, g[0], g[1])
    raise ValueError("no curve found")


if __name__ == "__main__":
    import sys
    bits = int(sys.argv[1]) if len(sys.argv) > 1 else 32
    print(find_toy_curve(bits, seed=7))
