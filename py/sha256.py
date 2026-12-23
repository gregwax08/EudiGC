# SHA-256 in Python, line by line the same as sha256_compress in the circuits.
# hashlib is used for normal hashes, sha256_compress for the
# single compressions of the tree nodes (hashlib always pads, so it can't do those).

import hashlib

# The SHA-256 constants (FIPS 180-4, 4.2.2 and 5.3.3). The circuits have the same numbers in decimal
K = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
     0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
     0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
     0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
     0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
     0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
     0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
     0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]
# The initial hash value H(0), FIPS 180-4 section 5.3.3 (https://doi.org/10.6028/NIST.FIPS.180-4): the first 32 bits
# of the fractional parts of the square roots of the first eight primes
IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

MASK = 0xffffffff


def add(a, b):
    # a + b, wrapping around at 2^32 like in the circuit
    return (a + b) & MASK


def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK


def sha256_compress(state, block):
    # one SHA-256 compression (FIPS 180-4, 6.2.2), the same steps as in the circuit
    w = list(block)
    for t in range(16, 64):
        s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >> 3)
        s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >> 10)
        w.append(add(add(w[t - 16], s0), add(w[t - 7], s1)))
    a, b, c, d, e, f, g, h = state
    for t in range(64):
        s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
        ch = (e & f) ^ (~e & g)
        t1 = add(add(add(h, s1), add(ch, K[t])), w[t])
        s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = add(s0, maj)
        h, g, f, e, d, c, b, a = g, f, e, add(d, t1), c, b, a, add(t1, t2)
    return [add(x, y) for x, y in zip(state, [a, b, c, d, e, f, g, h])]


def words(data):
    # bytes -> 32-bit words, big endian like SHA-256 (b"abcd" -> 0x61626364)
    return [int.from_bytes(data[i:i + 4], "big") for i in range(0, len(data), 4)]


def padded_blocks(message):
    # the 16-word blocks SHA-256 hashes for a message (FIPS 180-4, 5.1.1): the message, a single 1 bit (0x80),
    # zeros, and the length in bits as the last 8 bytes
    padded = message + b"\x80" + bytes((55 - len(message)) % 64) + (len(message) * 8).to_bytes(8, "big")
    ws = words(padded)
    return [ws[i:i + 16] for i in range(0, len(ws), 16)]


def sha256_words(message):
    # the normal SHA-256 as 8 words (hashlib)
    return words(hashlib.sha256(message).digest())


def node_hash(left, right):
    # the parent of two tree nodes: one compression of left || right (64 bytes, no padding), as node_hash in
    # garble/tree.garble.rs
    return sha256_compress(IV, left + right)


def check():
    # padded_blocks + sha256_compress must give the same as hashlib, for short and two-block messages
    for message in [b"", b"abc", bytes(range(55)), bytes(range(56)), bytes(range(120))]:
        state = IV
        for block in padded_blocks(message):
            state = sha256_compress(state, block)
        assert state == sha256_words(message), message
    return True


# --- the SHA-256 circuits ------------------------------------------------------------------------------------------

def sha_functions():
    # the Garble code of SHA-256: the helpers add / ch / maj, and sha256_compress
    from blocks import read_garble
    return [("sha256_helpers", read_garble("sha256_helpers.garble.rs")),
            ("sha256_compress", read_garble("sha256_compress.garble.rs"))]


# AND gates of one SHA-256 compression (measured) and gates per AND gate of the SHA-256 circuits (5.7-5.9 measured on
# the trees). Only for the memory estimate before compiling (Block.estimate); the reported numbers are compiled
COMPRESSION_AND = 22_573
SHA_GATES_PER_AND = 6


def sha_estimate(compressions, other_and=0):
    # the estimate of a circuit made of SHA-256 compressions and `other_and` further AND gates (comparisons, swaps)
    import runner
    and_gates = compressions * COMPRESSION_AND + other_and
    return {"and": and_gates, "gates": SHA_GATES_PER_AND * and_gates, "bytes_per_gate": runner.BYTES_PER_GATE_SHA}
