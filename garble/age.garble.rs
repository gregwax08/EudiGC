// Check 1 of the protocol (thesis 7.1): the date of birth read from the credential plus 18 years is not later than
// today, and today lies within the validity period of the credential (both bounds inclusive).
// Party 0 (relying party) inputs today's date and the age threshold (18), public values; the dates come from the
// credential (the shared values, the same wires as every other check). The relying party learns only true or false.

// A date as one number that compares like the date: year * 512 + month * 32 + day (day < 32, month < 16)
fn date_key(year: u16, month: u8, day: u8) -> u32 {
    ((year as u32) << 9u8) | ((month as u32) << 5u8) | (day as u32)
}

fn check_age(birth: (u16, u8, u8), valid_from: (u16, u8, u8), valid_until: (u16, u8, u8), v: (u16, u8, u8, u8))
             -> bool {
    let (today_year, today_month, today_day, threshold) = v;
    let today = date_key(today_year, today_month, today_day);
    // old enough exactly if the birthday "threshold" years later is today or earlier (+ threshold years = + threshold
    // * 512 in date_key). Someone born on 29 February turns 18 on 1 March in a year without 29 February (the dates
    // compare as numbers)
    let (birth_year, birth_month, birth_day) = birth;
    let adult = date_key(birth_year, birth_month, birth_day) + ((threshold as u32) << 9u8) <= today;
    // today lies within the validity period
    let (from_year, from_month, from_day) = valid_from;
    let (until_year, until_month, until_day) = valid_until;
    let from = date_key(from_year, from_month, from_day);
    let until = date_key(until_year, until_month, until_day);
    let valid = (from <= today) & (today <= until);
    adult & valid
}
