# Block "device": check 3 of the protocol (thesis 7.1), device binding. The secure element of the wallet (simulated:
# a Python test key) signs a message of this session with ECDSA; the circuit verifies the signature under the device
# public key read from the credential (the shared values). The key must stay hidden (it would link all
# presentations), so this is ECDSA with a public key that is an input of the circuit: a scalar multiplication with a
# variable base (py/gen_ecdsa.py, var_fn), verified with advice (py/ecdsa_advice.py, trace_variable). There is no
# on-curve check of the key: it comes from an issued credential (check 2).
#
# Two messages (the parameter device_message; `block device-kbjwt` is this block with the second one):
#   minimal  (batch issuance, 5.2.2 and 7.1, and the block alone) the short message
#                m = type value || len(client identifier) (2 bytes) || client identifier || nonce
#            It consists of public values only, so the relying party hashes it outside the circuit and inputs
#            z = SHA-256(m) (leftmost bits); in JKO13 the wallet would recompute z from the request it authenticated
#            (not simulated: a wrong z only makes every proof fail, it reveals nothing). The length
#            prefix makes m unambiguous (else a client identifier that is a prefix of another one, with a crafted
#            nonce, would give the same m). Freshness and the binding to the session come from the nonce and the
#            client identifier.
#   kbjwt    (the direct solution, 5.1.2: "device binding stays as in Section 3.1") the key binding JWT of SD-JWT
#            (RFC 9901, section 4.3) as binary fields:
#                typ ("kb+jwt") || iat (8 bytes) || len(aud) (2 bytes) || aud = client identifier || nonce || sd_hash
#            sd_hash (py/credential.py) is over the signed document, the issuer's signature and the disclosure, so it
#            identifies the credential: the message is secret and is hashed INSIDE the circuit, which builds it from
#            the relying party's client identifier and nonce (this is the comparison with "the nonce and the receiver"
#            of 5.1.2) and from the credential. iat is the wallet's time; the circuit checks window_start <= iat <=
#            window_end, both public values of the relying party (RFC 9901 section 7.3: "within an acceptable window";
#            the EUDI reference library accepts +- 5 seconds).

import credential as cred
import ec
import ecdsa_advice as adv
import gen_ecdsa
import lit
import runner
import sha256
from blocks import Block, register

TYPE_VALUE = b"EUDIGC-DEVICE-BINDING"       # the type value of the minimal message (5.2.2), a constant
KB_TYP = b"kb+jwt"                          # the typ of a key binding JWT (RFC 9901, section 4.3)
MESSAGES = ("minimal", "kbjwt")

_CONSTANTS = {}


def constants(curve, params):
    # comb tables and offset points, computed once per curve and window sizes
    key = (curve.name, params["fixed_window"], params["var_window"])
    if key not in _CONSTANTS:
        _CONSTANTS[key] = adv.Constants(curve, params["fixed_window"], params["var_window"])
    return _CONSTANTS[key]


def step_counts(curve, params):
    # how many checked steps and lookups one ECDSA verification has (used by the analytic count, py/components.py)
    nb = curve.n_bits
    wv, wf = params["var_window"], params["fixed_window"]
    mv, mf = len(adv.windows(nb, wv)), len(adv.windows(nb, wf))
    return {"add": (2 ** wv - 1) + (mv - 1) + (mf - 1) + 2, "dbl": (mv - 1) * wv, "select": mv, "comb": mf,
            "scalars": 1, "final": 1}


def minimal_message(client_id, nonce):
    return TYPE_VALUE + len(client_id).to_bytes(2, "big") + client_id + nonce


def kbjwt_message(iat, client_id, nonce, sd_hash):
    return KB_TYP + iat.to_bytes(8, "big") + len(client_id).to_bytes(2, "big") + client_id + nonce + sd_hash


def kbjwt_length(client_id_length):
    return len(KB_TYP) + 8 + 2 + client_id_length + 16 + 32


def kbjwt_function(curve, client_id_length):
    # Garble: kbjwt_digest(iat, client_id, nonce, sd) -> SHA-256 of the key binding JWT (binary fields, see above)
    lid = client_id_length
    data = ([f"{b}u8" for b in KB_TYP] + [f"(iat >> {s}u8) as u8" if s else "iat as u8" for s in range(56, -8, -8)]
            + [f"{b}u8" for b in lid.to_bytes(2, "big")] + [f"client_id[{i}usize]" for i in range(lid)]
            + [f"nonce[{i}usize]" for i in range(16)] + cred.digest_exprs("sd"))
    return cred.function("kbjwt_digest", f"iat: u64, client_id: [u8; {lid}], nonce: [u8; 16], sd: [u32; 8]",
                         f"the key binding JWT ({len(data)} bytes), hashed", cred.sha256_lines(data))


@register
class DeviceBlock(Block):
    id = "device"
    kind = "device"
    title = "check 3: the device signature on the session's message, under the device key from the credential"

    def __init__(self, params):
        super().__init__(params)
        self.curve = ec.get_curve(params["curve"])
        self.message = params.get("device_message", "minimal")
        if self.message not in MESSAGES:
            raise SystemExit(f"device_message must be one of {MESSAGES}, got {self.message!r}")
        self.shared = (("dev_x", "dev_y") if self.message == "minimal" else
                       ("birth", "valid_from", "valid_until", "handle", "dev_x", "dev_y", "issuer_r", "issuer_s"))
        self.consts = constants(self.curve, params)
        self.gen = gen_ecdsa.Gen(self.curve)
        self.fn = self.gen.var_fn(self.consts)
        self.lay = self.gen.lay

    def sizes(self):
        return {"curve": self.curve.name, "message": self.message, "wv": self.p["var_window"],
                "wf": self.p["fixed_window"]}

    def client_id_length(self):
        # the client identifier is a public value of fixed length per relying party (and so per circuit)
        from world import CLIENT_ID
        return len(CLIENT_ID)

    def rp_type(self):
        if self.message == "minimal":
            return f"[bool; {self.lay.NB}]"
        # client identifier, nonce, window start, window end
        return f"([u8; {self.client_id_length()}], [u8; 16], u64, u64)"

    def wallet_type(self):
        sig = gen_ecdsa.var_wallet_type(self.gen, self.consts)
        return sig if self.message == "minimal" else f"(u64, {sig})"

    def functions(self):
        if self.message == "minimal":
            return self.gen.functions()
        from block_direct import hash_bits_function
        return (sha256.sha_functions() + cred.helper_functions()
                + [cred.sd_hash_function(self.curve), kbjwt_function(self.curve, self.client_id_length()),
                   hash_bits_function(self.lay.NB)] + self.gen.functions())

    def check_fn(self):
        ft, nb = self.gen.field_type(), self.lay.NB
        if self.message == "minimal":
            return (f"fn check_device(dev_x: {ft}, dev_y: {ft}, v: [bool; {nb}], own: {self.wallet_type()}) -> bool {{\n"
                    f"    // v = z, the hash of the minimal message, computed by the relying party (public values)\n"
                    f"    let (r, s, sc, table, windows, comb, fin) = own;\n"
                    f"    {self.fn}(v, dev_x, dev_y, r, s, sc, table, windows, comb, fin)\n"
                    f"}}\n")
        b = self.curve.bits
        return (f"fn check_device({cred.credential_params(b)}, issuer_r: [bool; {nb}], issuer_s: [bool; {nb}], "
                f"v: {self.rp_type()}, own: {self.wallet_type()}) -> bool {{\n"
                f"    let (client_id, nonce, window_start, window_end) = v;\n"
                f"    let (iat, sig) = own;\n"
                f"    let (r, s, sc, table, windows, comb, fin) = sig;\n"
                f"    // the key binding JWT: sd_hash from the credential, aud and nonce from the relying party\n"
                f"    let sd = sd_hash_{b}(birth, valid_from, valid_until, handle, dev_x, dev_y, issuer_r, issuer_s);\n"
                f"    let z = hash_bits_{nb}(kbjwt_digest(iat, client_id, nonce, sd));\n"
                f"    let fresh = (window_start <= iat) & (iat <= window_end);\n"
                f"    fresh & {self.fn}(z, dev_x, dev_y, r, s, sc, table, windows, comb, fin)\n"
                f"}}\n")

    # --- the wallets' signatures and the inputs -------------------------------------------------------------------
    def setup(self, world):
        # every wallet's secure element signs the message of this session; replay shows a signature over the nonce of
        # an older session, wrong_client one for another relying party (a relayed request), stale_iat a key binding
        # JWT with an old iat, wrong_key signs with another key than the one in its credential
        if self.message == "kbjwt":
            self.ensure_issuer_signatures(world)
        for wallet in world.wallets.values():
            nonce = world.old_nonce if wallet.name == "replay" else world.nonce
            client_id = world.other_client_id if wallet.name == "wrong_client" else world.client_id
            wallet.data["iat"] = world.now - 60 if wallet.name == "stale_iat" else world.now
            z = ec.hash_to_z(world.curve, self.message_of(world, wallet, client_id, nonce))
            wallet.data["device_sig"] = ec.sign(world.curve, wallet.signing_key[0], z)

    def ensure_issuer_signatures(self, world):
        # the key binding JWT hashes the issuer's signature (sd_hash); with the direct block in the same
        # configuration it signed already, alone the issuer signs here the same way
        from block_direct import issuer_key
        key = issuer_key(world.curve)
        for wallet in world.wallets.values():
            if "issuer_sig" not in wallet.data:
                z = ec.hash_to_z(world.curve, cred.signed_document(wallet.credential(), world.curve))
                wallet.data["issuer_sig"] = ec.sign(world.curve, key[0], z)

    def message_of(self, world, wallet, client_id, nonce):
        # the message the wallet's device signs (or the relying party expects, with its own client_id and nonce)
        if self.message == "minimal":
            return minimal_message(client_id, nonce)
        sd = cred.sd_hash(wallet.shown(), world.curve, wallet.data["issuer_sig"])
        return kbjwt_message(wallet.data["iat"], client_id, nonce, sd)

    def z_expected(self, world, wallet):
        # z of the message with the relying party's own client identifier and nonce
        return ec.hash_to_z(world.curve, self.message_of(world, wallet, world.client_id, world.nonce))

    def rp_literal(self, world):
        if self.message == "minimal":
            return lit.bits(ec.hash_to_z(world.curve, minimal_message(world.client_id, world.nonce)), self.lay.NB)
        start, end = world.iat_window
        return f"({lit.u8s(world.client_id)}, {lit.u8s(world.nonce)}, {start}u64, {end}u64)"

    def trace(self, world, wallet):
        r, s = wallet.data["device_sig"]
        return adv.trace_variable(self.lay, self.consts, wallet.shown().device_key, self.z_expected(world, wallet), r, s)

    def literal_from_trace(self, world, wallet, trace):
        sig = gen_ecdsa.var_literal(self.lay, trace)
        return sig if self.message == "minimal" else f"({wallet.data['iat']}u64, {sig})"

    def wallet_literal(self, world, wallet):
        return self.literal_from_trace(world, wallet, self.trace(world, wallet))

    def expected(self, world, wallet):
        r, s = wallet.data["device_sig"]
        ok = ec.verify(world.curve, wallet.shown().device_key, self.z_expected(world, wallet), r, s)
        if self.message == "kbjwt":
            start, end = world.iat_window
            ok = ok and start <= wallet.data["iat"] <= end
        return ok

    # --- sizes ------------------------------------------------------------------------------------------------------
    def kbjwt_compressions(self):
        # the SHA-256 compressions of the key binding JWT: the disclosure, sd_hash and the message itself
        return (cred.compressions(4) + cred.compressions(cred.sd_hash_length(self.curve))
                + cred.compressions(kbjwt_length(self.client_id_length())))

    def analytic(self):
        # the count of the whole block from its components compiled alone (py/components.py)
        import components
        comp = components.measure_components(self.curve, self.p, log=lambda *args: None)
        model = components.device_model(self.curve, self.p, comp, self.message)
        counts = ", ".join(f"{v} {k}" for k, v in model["counts"].items())
        return {**{k: model[k] for k in components.GATE_KEYS},
                "source": f"components compiled alone at {self.curve.name} x counts ({counts}); AND gates: "
                          f"{components.and_formula(model)}"}

    def estimate(self):
        # rough upper bound before compiling (the exact count comes from the components, py/components.py): every
        # step about 5 products of B x B bits at ~2 B^2 AND gates, about 3 gates per AND gate
        counts = step_counts(self.curve, self.p)
        b = self.curve.bits
        and_gates = (counts["add"] + counts["dbl"]) * 5 * 2 * b * b
        if self.message == "kbjwt":
            and_gates += self.kbjwt_compressions() * sha256.COMPRESSION_AND
        return {"and": and_gates, "gates": 3 * and_gates, "bytes_per_gate": runner.ecdsa_bytes_per_gate(b)}
