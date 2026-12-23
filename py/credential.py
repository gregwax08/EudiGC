# The credential (thesis 5.2.1, 7.1) and its hashes, in Python and as Garble code.
#
# The credential holds exactly the values that chapters 5-7 need, and nothing else (no salt, no other randomness):
#     date of birth        year (2 bytes), month, day      4 bytes
#     valid from           the same encoding               4 bytes
#     valid until          the same encoding               4 bytes
#     revocation handle    u32                             4 bytes
#     device public key    x, y, big endian                2 x byte_len bytes (toy32: 2 x 4, P-256: 2 x 32)
# All numbers are big endian, as SHA-256 reads them.
#
# Batch issuance (5.2): the leaf of a credential is its SHA-256 digest
#     d = SHA-256(birth || valid_from || valid_until || handle || device_x || device_y)
# The direct solution (5.1, an SD-JWT VC reduced to what its checks need): the date of birth is a disclosure, the
# issuer signs a document that holds the digest of the disclosure instead of the date:
#     disclosure       = birth
#     signed document  = SHA-256(disclosure) || valid_from || valid_until || handle || device_x || device_y
# The wallet presents the signed document, the issuer's signature (r, s) and the disclosure; the sd_hash of its key
# binding JWT (py/block_device.py) is computed over exactly these:
#     sd_hash          = SHA-256(signed document || r || s || disclosure)
#
# In the circuit the credential's values are input once, as the "shared values" of py/blocks.py: birth, valid_from
# and valid_until as (u16, u8, u8), handle as u32, the device key as [bool; B] each (lowest bit first, like all big
# numbers of the ECDSA code), the issuer's signature as [bool; NB] each. Every check reads the same wires (7.1).

import dataclasses
import datetime

from sha256 import IV, sha256_words


@dataclasses.dataclass
class Credential:
    birth: datetime.date
    valid_from: datetime.date
    valid_until: datetime.date
    handle: int
    device_key: tuple          # the device public key (x, y)


def date_bytes(d):
    return d.year.to_bytes(2, "big") + bytes([d.month, d.day])


def number_bytes(x, bits):
    return x.to_bytes((bits + 7) // 8, "big")


def credential_bytes(c, curve):
    # the bytes of a credential of batch issuance (5.2), the preimage of its leaf
    x, y = c.device_key
    return (date_bytes(c.birth) + date_bytes(c.valid_from) + date_bytes(c.valid_until) + c.handle.to_bytes(4, "big")
            + number_bytes(x, curve.bits) + number_bytes(y, curve.bits))


def leaf(c, curve):
    # the leaf d of batch issuance: SHA-256 of the credential, as 8 words
    return sha256_words(credential_bytes(c, curve))


def disclosure(c):
    # the disclosure of the direct solution: the date of birth
    return date_bytes(c.birth)


def signed_document(c, curve):
    # the document the issuer signs in the direct solution (5.1)
    x, y = c.device_key
    digest = b"".join(w.to_bytes(4, "big") for w in sha256_words(disclosure(c)))
    return (digest + date_bytes(c.valid_from) + date_bytes(c.valid_until) + c.handle.to_bytes(4, "big")
            + number_bytes(x, curve.bits) + number_bytes(y, curve.bits))


def sd_hash(c, curve, signature):
    # the sd_hash of the key binding JWT (direct solution): over the signed document, the issuer's signature and the
    # disclosure, as bytes
    r, s = signature
    data = signed_document(c, curve) + number_bytes(r, curve.n_bits) + number_bytes(s, curve.n_bits) + disclosure(c)
    return b"".join(w.to_bytes(4, "big") for w in sha256_words(data))


# --- Garble ----------------------------------------------------------------------------------------------------------

def compressions(length):
    # SHA-256 compressions of a message of `length` bytes (with the padding: 1 byte 0x80 and 8 bytes of length)
    return (length + 9 + 63) // 64


def credential_length(curve):
    return 16 + 2 * curve.byte_len


def signed_document_length(curve):
    return 32 + 12 + 2 * curve.byte_len


def sd_hash_length(curve):
    return signed_document_length(curve) + 2 * ((curve.n_bits + 7) // 8) + 4


HELPERS = """// One 32-bit word of a SHA-256 block from 4 bytes, big endian (the first byte is the highest)
fn cred_word(a: u8, b: u8, c: u8, d: u8) -> u32 {
    ((a as u32) << 24u8) | ((b as u32) << 16u8) | ((c as u32) << 8u8) | (d as u32)
}

// One byte from 8 bits, lowest first. Each if only picks one of two constants, so this costs no gate
fn cred_byte(b0: bool, b1: bool, b2: bool, b3: bool, b4: bool, b5: bool, b6: bool, b7: bool) -> u8 {
    (if b0 { 1u8 } else { 0u8 }) | (if b1 { 2u8 } else { 0u8 }) | (if b2 { 4u8 } else { 0u8 })
        | (if b3 { 8u8 } else { 0u8 }) | (if b4 { 16u8 } else { 0u8 }) | (if b5 { 32u8 } else { 0u8 })
        | (if b6 { 64u8 } else { 0u8 }) | (if b7 { 128u8 } else { 0u8 })
}
"""


def padding(length):
    # the SHA-256 padding of a message of `length` bytes: 0x80, zeros, the length in bits (8 bytes)
    zeros = (55 - length) % 64
    return [128] + [0] * zeros + list((length * 8).to_bytes(8, "big"))


def date_exprs(name):
    # the 4 bytes of a date (y, m, d) that was unpacked as {name}_y, {name}_m, {name}_d
    return [f"({name}_y >> 8u8) as u8", f"{name}_y as u8", f"{name}_m", f"{name}_d"]


def u32_exprs(name):
    return [f"({name} >> {s}u8) as u8" if s else f"{name} as u8" for s in (24, 16, 8, 0)]


def bits_exprs(name, bits):
    # a number given as [bool; bits] (lowest bit first) as big-endian bytes
    length = (bits + 7) // 8
    out = []
    for k in range(length):
        base = 8 * (length - 1 - k)
        out.append("cred_byte(" + ", ".join(f"{name}[{base + j}usize]" if base + j < bits else "false"
                                           for j in range(8)) + ")")
    return out


def digest_exprs(name):
    # a SHA-256 result [u32; 8] as 32 bytes
    return [e for i in range(8) for e in u32_exprs(f"{name}[{i}usize]")]


def sha256_lines(byte_exprs, result="state"):
    # Garble statements that hash a fixed-length message given as byte expressions into `result` ([u32; 8])
    data = list(byte_exprs) + [f"{b}u8" for b in padding(len(byte_exprs))]
    words = [f"cred_word({', '.join(data[i:i + 4])})" for i in range(0, len(data), 4)]
    iv = ", ".join(f"{w}u32" for w in IV)
    lines = [f"// SHA-256 initial hash value H(0), FIPS 180-4 section 5.3.3", f"let mut {result} = [{iv}];"]
    for i in range(0, len(words), 16):
        lines.append(f"{result} = sha256_compress({result}, [")
        lines += [f"    {w}," for w in words[i:i + 16]]
        lines.append("]);")
    return lines


def function(name, params, comment, body_lines, ret="[u32; 8]", result="state"):
    text = "\n".join("    " + line for line in body_lines)
    return (name, f"// {comment}\nfn {name}({params}) -> {ret} {{\n{text}\n    {result}\n}}\n")


UNPACK_DATES = ["let (birth_y, birth_m, birth_d) = birth;", "let (from_y, from_m, from_d) = valid_from;",
                "let (until_y, until_m, until_d) = valid_until;"]


def credential_params(curve_bits):
    return (f"birth: (u16, u8, u8), valid_from: (u16, u8, u8), valid_until: (u16, u8, u8), handle: u32, "
            f"dev_x: [bool; {curve_bits}], dev_y: [bool; {curve_bits}]")


def leaf_function(curve):
    # Garble: credential_leaf_<B>(the credential's values) -> d = SHA-256(credential), batch issuance (5.2)
    b = curve.bits
    data = (date_exprs("birth") + date_exprs("from") + date_exprs("until") + u32_exprs("handle")
            + bits_exprs("dev_x", b) + bits_exprs("dev_y", b))
    return function(f"credential_leaf_{b}", credential_params(b),
                    f"the leaf of a credential: SHA-256 of its {len(data)} bytes (py/credential.py)",
                    UNPACK_DATES + sha256_lines(data))


def signed_document_lines(curve):
    # Garble statements: the disclosure's digest, then the bytes of the signed document (direct solution, 5.1)
    b = curve.bits
    lines = sha256_lines(date_exprs("birth"), "disclosure_digest")
    data = (digest_exprs("disclosure_digest") + date_exprs("from") + date_exprs("until") + u32_exprs("handle")
            + bits_exprs("dev_x", b) + bits_exprs("dev_y", b))
    return lines, data


def signed_document_function(curve):
    # Garble: signed_document_digest_<B>(the credential's values) -> SHA-256 of the signed document
    lines, data = signed_document_lines(curve)
    return function(f"signed_document_digest_{curve.bits}", credential_params(curve.bits),
                    f"direct solution: SHA-256 of the signed document ({len(data)} bytes) with the digest of the "
                    f"disclosure (the date of birth) in it", UNPACK_DATES + lines + sha256_lines(data))


def sd_hash_function(curve):
    # Garble: sd_hash_<B>(the credential's values, issuer_r, issuer_s) -> the sd_hash of the key binding JWT
    nb = curve.n_bits
    lines, document = signed_document_lines(curve)
    data = document + bits_exprs("issuer_r", nb) + bits_exprs("issuer_s", nb) + date_exprs("birth")
    params = credential_params(curve.bits) + f", issuer_r: [bool; {nb}], issuer_s: [bool; {nb}]"
    return function(f"sd_hash_{curve.bits}", params,
                    f"direct solution: sd_hash = SHA-256(signed document || r || s || disclosure), {len(data)} bytes",
                    UNPACK_DATES + lines + sha256_lines(data))


def helper_functions():
    return [("credential_helpers", HELPERS)]
