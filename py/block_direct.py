# Block "direct": the direct solution (thesis 5.1), check 2 with the scheme the EUDI Wallet uses today: the issuer's
# ES256 signature (ECDSA P-256 + SHA-256) on an SD-JWT VC, reduced to what its checks need (py/credential.py):
#     the circuit hashes the disclosure (the date of birth) and builds the signed document from that digest and the
#     other values of the credential; it hashes the signed document and verifies the issuer's signature (r, s) on it.
# Building the signed document from the digest of the disclosure is the comparison of 5.1.1 ("compares the digest
# with the digests in the signed document"): the document holds exactly one digest, and a different date of birth
# gives a different document, whose signature fails. The signature is verified with advice (py/ecdsa_advice.py).
#
# The issuer's public key is a public value: the relying party inputs it (one circuit for every issuer and key
# rotation; the wallet checks it against the trusted list of issuer keys). The signature (issuer_r, issuer_s) is a
# shared value, because the key binding JWT of the device binding (py/block_device.py) hashes it too.

import hashlib

import credential as cred
import ec
import ecdsa_advice as adv
import gen_ecdsa
import lit
import runner
import sha256
from block_device import constants, step_counts
from blocks import Block, register


def issuer_key(curve, label=b""):
    # a simulated issuer (PID provider) key: fixed per curve (and label). A second issuer (tests) uses another label
    seed = b"EudiGC issuer key " + curve.name.encode() + label
    d = int.from_bytes(hashlib.sha256(seed).digest(), "big") % (curve.n - 1) + 1
    return d, ec.mul(curve, d, curve.g)


def hash_bits_function(nb):
    # the leftmost nb bits of a SHA-256 result ([u32; 8], big endian) as [bool; nb], lowest bit first (ECDSA's z)
    bits = []
    for i in range(nb):
        k = 256 - nb + i
        bits.append(f"((h[{7 - k // 32}usize] >> {k % 32}u8) & 1u32) == 1u32")
    body = ",\n        ".join(bits)
    return (f"hash_bits_{nb}",
            f"// ECDSA's z: the leftmost {nb} bits of the hash, lowest bit first (no gate, only wiring)\n"
            f"fn hash_bits_{nb}(h: [u32; 8]) -> [bool; {nb}] {{\n    [\n        {body}\n    ]\n}}\n")


def ecdsa_steps(curve, params):
    # the checked steps and lookups of one ES256 verification with the issuer key as an input (used by the analytic
    # count, py/components.py): the same steps as the device binding
    return dict(step_counts(curve, params))


def credential_compressions(curve):
    # the SHA-256 compressions of the credential in this block: the disclosure, then the signed document
    return cred.compressions(4) + cred.compressions(cred.signed_document_length(curve))


def direct_steps(curve, params):
    # the ES256 verification + the SHA-256 compressions of the credential
    steps = ecdsa_steps(curve, params)
    steps["sha_compressions"] = credential_compressions(curve)
    return steps


class IssuerSignature:
    # The issuer's ES256 signature check inside the circuit. The relying party inputs the issuer's public key (x, y) as
    # [bool; B] each (a public value). u2 * Q with a table k Q + D built in the circuit and B / w windows of w doublings
    # (gen_ecdsa.var_fn; the key is a public value that the wallet checks against the trusted list).
    # The wallet knows which issuer signed its credential, so it computes the advice for that issuer's key.
    def __init__(self, curve, params):
        self.curve = curve
        self.params = params
        self.consts = constants(curve, params)
        self.key = issuer_key(curve)
        self.gen = gen_ecdsa.Gen(curve)
        self.lay = self.gen.lay
        self.fn = self.gen.var_fn(self.consts)
        self.name = f"issuer_sig_{self.gen.tag}"

    def sizes(self):
        return {"wv": self.params["var_window"], "wf": self.params["fixed_window"]}

    def estimate(self):
        # rough upper bound before compiling: every step about 5 products of B x B bits at ~2 B^2 AND gates, ~4 gates
        # per AND gate, and garble_lang's RAM per gate of ECDSA circuits
        steps = ecdsa_steps(self.curve, self.params)
        b = self.curve.bits
        and_gates = (steps["add"] + steps.get("dbl", 0)) * 5 * 2 * b * b
        return {"and": and_gates, "gates": 4 * and_gates, "bytes_per_gate": runner.ecdsa_bytes_per_gate(b)}

    def key_type(self):
        # the relying party's input: the issuer key
        ft = self.gen.field_type()
        return f"({ft}, {ft})"

    def advice_type(self):
        # the wallet's own input: the advice of the verification (r and s are shared values)
        return gen_ecdsa.var_wallet_type(self.gen, self.consts, rs=False)

    def functions(self):
        nb = self.lay.NB
        wrapper = (f"// The issuer's signature (r, s) on z with the key the relying party inputs (variable base)\n"
                   f"fn {self.name}(z: [bool; {nb}], key: {self.key_type()}, r: [bool; {nb}], s: [bool; {nb}], "
                   f"advice: {self.advice_type()}) -> bool {{\n"
                   f"    let (qx, qy) = key;\n"
                   f"    let (sc, table, windows, comb, fin) = advice;\n"
                   f"    {self.fn}(z, qx, qy, r, s, sc, table, windows, comb, fin)\n"
                   f"}}\n")
        return self.gen.functions() + [(self.name, wrapper)]

    def key_literal(self, q=None):
        q = q or self.key[1]
        return f"({lit.bits(q[0], self.lay.B)}, {lit.bits(q[1], self.lay.B)})"

    def trace(self, z, r, s, q=None):
        # the wallet's advice for the signature (r, s) on z, with the key q (default: the issuer's)
        return adv.trace_variable(self.lay, self.consts, q or self.key[1], z, r, s)

    def literal(self, trace):
        return gen_ecdsa.var_literal(self.lay, trace, rs=False)


@register
class DirectBlock(Block):
    id = "direct"
    kind = "presentation"
    title = "check 2, direct solution (5.1): the issuer's ES256 signature on the signed document"
    shared = ("birth", "valid_from", "valid_until", "handle", "dev_x", "dev_y", "issuer_r", "issuer_s")

    def __init__(self, params):
        super().__init__(params)
        self.curve = ec.get_curve(params["curve"])
        self.sig = IssuerSignature(self.curve, params)
        self.key = self.sig.key
        self.gen = self.sig.gen
        self.lay = self.gen.lay

    def sizes(self):
        return {"curve": self.curve.name, **self.sig.sizes()}

    def rp_type(self):
        return self.sig.key_type()

    def wallet_type(self):
        return self.sig.advice_type()

    def functions(self):
        return (sha256.sha_functions() + cred.helper_functions()
                + [cred.signed_document_function(self.curve), hash_bits_function(self.lay.NB)] + self.sig.functions())

    def check_fn(self):
        b, nb = self.curve.bits, self.lay.NB
        return (f"fn check_direct({cred.credential_params(b)}, issuer_r: [bool; {nb}], issuer_s: [bool; {nb}], "
                f"v: {self.sig.key_type()}, own: {self.wallet_type()}) -> bool {{\n"
                f"    // z = the leftmost bits of SHA-256 of the signed document, built from the credential's values\n"
                f"    let z = hash_bits_{nb}(signed_document_digest_{b}(birth, valid_from, valid_until, handle, dev_x, "
                f"dev_y));\n"
                f"    {self.sig.name}(z, v, issuer_r, issuer_s, own)\n"
                f"}}\n")

    def setup(self, world):
        # the issuer signs every wallet's signed document (as issued: the forged wallet changes its date of birth
        # later); forged_sig's document is signed with an attacker's key instead of the issuer's
        attacker = ec.keygen(world.curve)
        for wallet in world.wallets.values():
            z = ec.hash_to_z(world.curve, cred.signed_document(wallet.credential(), world.curve))
            key = attacker[0] if wallet.name == "forged_sig" else self.key[0]
            wallet.data["issuer_sig"] = ec.sign(world.curve, key, z)

    def rp_literal(self, world):
        return self.sig.key_literal()

    def z_shown(self, world, wallet):
        # z of the signed document the wallet shows
        return ec.hash_to_z(world.curve, cred.signed_document(wallet.shown(), world.curve))

    def trace(self, world, wallet):
        r, s = wallet.data["issuer_sig"]
        return self.sig.trace(self.z_shown(world, wallet), r, s)

    def literal_from_trace(self, world, wallet, trace):
        return self.sig.literal(trace)

    def wallet_literal(self, world, wallet):
        return self.literal_from_trace(world, wallet, self.trace(world, wallet))

    def expected(self, world, wallet):
        r, s = wallet.data["issuer_sig"]
        return ec.verify(world.curve, self.key[1], self.z_shown(world, wallet), r, s)

    def analytic(self):
        # the count of the whole block from its components compiled alone (py/components.py)
        import components
        comp = components.measure_components(self.curve, self.p, log=lambda *args: None)
        model = components.direct_model(self.curve, self.p, comp)
        counts = ", ".join(f"{v} {k}" for k, v in model["counts"].items())
        return {**{k: model[k] for k in components.GATE_KEYS},
                "source": f"components compiled alone at {self.curve.name} x counts ({counts}); AND gates: "
                          f"{components.and_formula(model)}"}

    def estimate(self):
        # the ES256 check (IssuerSignature.estimate) + the SHA-256 compressions of the credential
        sig = self.sig.estimate()
        sha = credential_compressions(self.curve) * sha256.COMPRESSION_AND
        return {"and": sig["and"] + sha, "gates": sig["gates"] + 4 * sha, "bytes_per_gate": sig["bytes_per_gate"]}
