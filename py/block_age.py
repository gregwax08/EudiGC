# Block "age": check 1 of the protocol (thesis 7.1): date of birth + 18 years <= today, and valid_from <= today <=
# valid_until. Circuit: garble/age.garble.rs.

from blocks import Block, read_garble, register


@register
class AgeBlock(Block):
    id = "age"
    kind = "age"
    title = "check 1: date of birth + 18 years <= today, today within the validity period"
    shared = ("birth", "valid_from", "valid_until")

    def rp_type(self):
        # today's year, month, day and the threshold
        return "(u16, u8, u8, u8)"

    def functions(self):
        return [("age", read_garble("age.garble.rs"))]

    def rp_literal(self, world):
        return world.today_literal()

    def expected(self, world, wallet):
        return world.dates_ok(wallet.shown())

    def estimate(self):
        # no size parameter, a few hundred AND gates
        return {"and": 1_000, "gates": 2_500}
