// SHA-256 (helpers named sha_add, sha_ch, sha_maj, sha_rotr,
// so they don't clash with the functions of other blocks in a combined circuit)
// Hand-written adder, cheaper ch and maj (22,573 AND gates per sha256_compress)

// a + b bit by bit, from the lowest bit up (ripple carry), with 1 AND gate per bit: the adder of Kolesnikov,
// Sadeghi, Schneider (CANS 2009, ePrint 2009/411). Garble's u64 + needs about 2.5 times the AND gates
fn sha_add(a: u32, b: u32) -> u32 {
    let mut sum = 0u32;
    let mut carry = 0u32;
    for i in 0u8..32u8 {
        let a_i = (a >> i) & 1u32;
        let b_i = (b >> i) & 1u32;
        sum = sum | ((a_i ^ b_i ^ carry) << i);
        // the next carry is 1 if at least two of a_i, b_i, carry are 1 (sha_maj below, with one AND instead of three).
        // The carry out of bit 31 is dropped, so the sum wraps around at 2^32
        carry = ((a_i ^ carry) & (b_i ^ carry)) ^ carry;
    }
    sum
}

// Ch of FIPS 180-4 (4.1.2), (x & y) ^ (!x & z), with 1 AND per bit instead of 2: (y ^ z) is 0 where y and z agree,
// so x only decides where they differ (the multiplexer of Kolesnikov, Schneider, ICALP 2008)
fn sha_ch(x: u32, y: u32, z: u32) -> u32 {
    z ^ (x & (y ^ z))
}

// Maj of FIPS 180-4 (4.1.2), (x & y) ^ (x & z) ^ (y & z), with 1 AND per bit instead of 3: if x == y the result is y,
// else x ^ y = 1 and the result is z
fn sha_maj(x: u32, y: u32, z: u32) -> u32 {
    ((x ^ y) & (y ^ z)) ^ y
}
