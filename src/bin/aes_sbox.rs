// The AES S-box from first principles: the inverse in GF(2^8), then the
// affine map.
// Run with: cargo run --bin aes_sbox

fn main() {
    for i in vec![0x23 as u8, 0x57, 0x43] {
        println!("S({}) = {}", i, sbox(i));
    }
}

fn xtime(a: u8) -> u8 {
    let shifted = a << 1;
    if a & 0x80 != 0 {
        shifted ^ 0x1b
    } else {
        shifted
    }
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut result = 0;
    for _ in 0..8 {
        if b & 1 != 0 {
            result ^= a; // Include this power of x times a
        }
        a = xtime(a); // Next power of x times a
        b >>= 1; // Next coefficient of b
    }
    result
}

fn gf_pow(mut base: u8, mut exponent: u8) -> u8 {
    let mut result = 1;
    while exponent != 0 {
        if exponent & 1 != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exponent >>= 1;
    }
    result
}

fn sbox(a: u8) -> u8 {
    let y = gf_pow(a, 254);
    y ^ y.rotate_left(1)
        ^ y.rotate_left(2)
        ^ y.rotate_left(3)
        ^ y.rotate_left(4)
        ^ 0x63
}
