// rotate right: the bits that fall out on the right come back in on the left
fn sha_rotr(x: u32, n: u8) -> u32 {
    (x >> n) | (x << (32u8 - n))
}

// One SHA-256 compression (FIPS 180-4, 6.2.2): mixes one 512-bit block into the 256-bit state.
// The same steps as sha256_compress in py/sha256.py.
fn sha256_compress(state: [u32; 8], block: [u32; 16]) -> [u32; 8] {
    // the 64 round constants K (in hex in py/sha256.py, Garble only has decimal numbers)
    let k = [
        1116352408u32, 1899447441u32, 3049323471u32, 3921009573u32, 961987163u32, 1508970993u32, 2453635748u32, 2870763221u32,
        3624381080u32, 310598401u32, 607225278u32, 1426881987u32, 1925078388u32, 2162078206u32, 2614888103u32, 3248222580u32,
        3835390401u32, 4022224774u32, 264347078u32, 604807628u32, 770255983u32, 1249150122u32, 1555081692u32, 1996064986u32,
        2554220882u32, 2821834349u32, 2952996808u32, 3210313671u32, 3336571891u32, 3584528711u32, 113926993u32, 338241895u32,
        666307205u32, 773529912u32, 1294757372u32, 1396182291u32, 1695183700u32, 1986661051u32, 2177026350u32, 2456956037u32,
        2730485921u32, 2820302411u32, 3259730800u32, 3345764771u32, 3516065817u32, 3600352804u32, 4094571909u32, 275423344u32,
        430227734u32, 506948616u32, 659060556u32, 883997877u32, 958139571u32, 1322822218u32, 1537002063u32, 1747873779u32,
        1955562222u32, 2024104815u32, 2227730452u32, 2361852424u32, 2428436474u32, 2756734187u32, 3204031479u32, 3329325298u32,
    ];

    // the message schedule: the 16 words of the block, then 48 more words mixed from the earlier ones
    let mut w = [0u32; 64];
    for t in 0usize..16usize {
        w[t] = block[t];
    }
    for t in 16usize..64usize {
        let s0 = sha_rotr(w[t - 15usize], 7u8) ^ sha_rotr(w[t - 15usize], 18u8) ^ (w[t - 15usize] >> 3u8);
        let s1 = sha_rotr(w[t - 2usize], 17u8) ^ sha_rotr(w[t - 2usize], 19u8) ^ (w[t - 2usize] >> 10u8);
        w[t] = sha_add(sha_add(w[t - 16usize], s0), sha_add(w[t - 7usize], s1));
    }

    // the 64 rounds, on the working variables a to h
    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];
    for t in 0usize..64usize {
        let s1 = sha_rotr(e, 6u8) ^ sha_rotr(e, 11u8) ^ sha_rotr(e, 25u8);
        let t1 = sha_add(sha_add(sha_add(h, s1), sha_add(sha_ch(e, f, g), k[t])), w[t]);
        let s0 = sha_rotr(a, 2u8) ^ sha_rotr(a, 13u8) ^ sha_rotr(a, 22u8);
        let t2 = sha_add(s0, sha_maj(a, b, c));
        h = g;
        g = f;
        f = e;
        e = sha_add(d, t1);
        d = c;
        c = b;
        b = a;
        a = sha_add(t1, t2);
    }

    // add the result to the state it started from
    [sha_add(state[0], a), sha_add(state[1], b), sha_add(state[2], c), sha_add(state[3], d),
     sha_add(state[4], e), sha_add(state[5], f), sha_add(state[6], g), sha_add(state[7], h)]
}

