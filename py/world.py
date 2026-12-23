# The simulated world of one run: the relying party's public values (today, the threshold 18, its client identifier,
# the nonce, its time for the iat window), and a few
# test wallets, each with its credential (py/credential.py). The blocks add what they need in their setup(): the
# revocation block gives out the revocation handles, the presentation block signs the credentials or puts them into
# the batch trees, the device block signs the device message, the revocation block revokes.

import dataclasses
import datetime
import secrets
import time

import ec
import lit
from credential import Credential

THRESHOLD = 18
# the client identifier of the relying party (OpenID4VP client_id with the prefix of an X.509 certificate), and of
# another relying party (the relay attack of 5.1.2)
CLIENT_ID = b"x509_san_dns:shop.example"
OTHER_CLIENT_ID = b"x509_san_dns:othr.example"
# the window around the relying party's time in which the iat of a key binding JWT is accepted (seconds)
IAT_SKEW = 5

# The test wallets. Each negative case has its own wallet; "valid" and "exactly_18" must pass every check.
#   valid             adult, credential valid, not revoked, signs with the device key of its credential
#   exactly_18        turns 18 today, and today is the first and the last day of its validity period (all bounds
#                     inclusive); on 29 February the youngest adult, born on 28 February (see years_before)
#   minor             17 years old                                                          (check 1)
#   almost_18         turns 18 tomorrow                                                     (check 1)
#   expired           the validity period ended yesterday                                   (check 1)
#   not_yet_valid     the validity period starts tomorrow                                   (check 1)
#   forged            shows another date of birth than the issuer issued (a minor pretending
#                     to be adult): the signature or the path no longer fits                (check 2)
#   forged_sig        a credential the issuer never issued: signed with an attacker's key
#                     (direct) or a path to a root the attacker made (batch)                (check 2)
#   wrong_key         its device signs with another key than the one in its credential      (check 3)
#   replay            shows a device signature over the nonce of an older session           (check 3)
#   wrong_client      its device signed for another relying party (a relayed request)       (check 3)
#   stale_iat         its key binding JWT has an iat outside the relying party's window     (check 3, only the
#                     key binding JWT of the direct solution has an iat: with the minimal message it passes)
#   revoked           its credential is revoked                                             (check 4)
WALLET_NAMES = ["valid", "exactly_18", "minor", "almost_18", "expired", "not_yet_valid", "forged", "forged_sig",
                "wrong_key", "replay", "wrong_client", "stale_iat", "revoked"]


def years_before(day, years):
    # the latest date of birth that is `years` years old on `day`: the same day `years` years earlier, 28 February for
    # 29 February in a year without it. Check 1 counts the years like the calendar ((year + 18, month, day) <= today),
    # so someone born on 1 March is 18 only from 1 March on; nobody turns 18 on 29 February (18 years earlier is never
    # a leap year), the youngest adult on that day was born on 28 February
    try:
        return day.replace(year=day.year - years)
    except ValueError:
        return day.replace(year=day.year - years, month=2, day=28)


def date_key(d):
    # a date as a number that compares like the date (the same as date_key in garble/age.garble.rs)
    return (d.year << 9) | (d.month << 5) | d.day


class Wallet:
    def __init__(self, name, birth, valid_from, valid_until):
        self.name = name
        self.birth = birth
        self.valid_from = valid_from
        self.valid_until = valid_until
        self.handle = None                      # the revocation handle, given out by the revocation block
        self.device_key = None                  # (d, (x, y)) of its secure element, set in World.__init__
        self.signing_key = None                 # the key its device really signs with (wrong_key: another one)
        self.shown_changes = {}                 # credential values it shows differently from what was issued
        self.data = {}                          # per block: signatures, paths, witnesses, advice ...

    def credential(self):
        # the credential as the issuer issued it
        return Credential(self.birth, self.valid_from, self.valid_until, self.handle, self.device_key[1])

    def shown(self):
        # the credential as the wallet inputs it into the circuit (forged: with another date of birth)
        return dataclasses.replace(self.credential(), **self.shown_changes)


class World:
    def __init__(self, params, names=None, today=None):
        self.p = params
        self.curve = ec.get_curve(params["curve"])
        self.today = today or datetime.date.today()
        self.threshold = THRESHOLD
        self.client_id = CLIENT_ID
        self.other_client_id = OTHER_CLIENT_ID
        self.nonce = secrets.token_bytes(16)
        self.old_nonce = secrets.token_bytes(16)
        self.now = int(time.time())
        self.iat_window = (self.now - IAT_SKEW, self.now + IAT_SKEW)
        self.wallets = {}
        day = datetime.timedelta(days=1)
        for name in names or WALLET_NAMES:
            birth = years_before(self.today, 30) - secrets.randbelow(300) * day
            valid_from, valid_until = self.today - 365 * day, self.today + 2 * 365 * day
            if name == "minor":
                birth = years_before(self.today, 17)
            elif name == "almost_18":
                birth = years_before(self.today, 18) + day
            elif name == "exactly_18":
                birth = years_before(self.today, 18)
                valid_from = valid_until = self.today
            elif name == "expired":
                valid_until = self.today - day
            elif name == "not_yet_valid":
                valid_from = self.today + day
            wallet = Wallet(name, birth, valid_from, valid_until)
            if name == "forged":
                # issued as a minor, shows an adult date of birth with the signature / path of the issued credential
                wallet.birth = years_before(self.today, 16)
                wallet.shown_changes = {"birth": years_before(self.today, 30)}
            wallet.device_key = ec.keygen(self.curve)
            wallet.signing_key = ec.keygen(self.curve) if name == "wrong_key" else wallet.device_key
            self.wallets[name] = wallet

    def today_literal(self):
        # the relying party's input of check 1: (today's year, month, day, threshold)
        return f"({self.today.year}u16, {self.today.month}u8, {self.today.day}u8, {self.threshold}u8)"

    def shared_literal(self, wallet, name):
        # the wallet's literal of one shared value (py/blocks.py): the credential as it shows it
        c = wallet.shown()
        if name in ("birth", "valid_from", "valid_until"):
            d = getattr(c, name)
            return f"({d.year}u16, {d.month}u8, {d.day}u8)"
        if name == "handle":
            return lit.u32(c.handle)
        if name == "dev_x":
            return lit.bits(c.device_key[0], self.curve.bits)
        if name == "dev_y":
            return lit.bits(c.device_key[1], self.curve.bits)
        if name in ("issuer_r", "issuer_s"):
            r, s = wallet.data["issuer_sig"]
            return lit.bits(r if name == "issuer_r" else s, self.curve.n_bits)
        raise KeyError(name)

    def dates_ok(self, c):
        # the Python reference of check 1: date of birth + 18 years <= today, valid_from <= today <= valid_until
        birth = date_key(c.birth) + (self.threshold << 9)
        today = date_key(self.today)
        return birth <= today and date_key(c.valid_from) <= today <= date_key(c.valid_until)
