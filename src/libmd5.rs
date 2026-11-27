// MD5 written out by hand, in a form that can be run from any starting state.
// The length-extension attack in src/bin/broken_md5.rs relies on that.

pub type State = [u32; 4];

// Every MD5 computation starts from this state.
pub const INITIAL_STATE: State = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];

// Left-rotation amounts: one row per round, used in turn within the round.
const SHIFTS: [[u32; 4]; 4] = [
    [7, 12, 17, 22],
    [5, 9, 14, 20],
    [4, 11, 16, 23],
    [6, 10, 15, 21],
];

// The constant added in step i: the first 32 fractional bits of |sin(i + 1)|.
fn constant(i: usize) -> u32 {
    (((i + 1) as f64).sin().abs() * 4294967296.0) as u32
}

// The padding MD5 appends to a message of `len` bytes: a 0x80 byte, zeros
// until the length is 56 mod 64, then `len` in bits as a 64-bit little-endian
// integer. It depends on the length of the message only, not on its contents.
pub fn padding(len: usize) -> Vec<u8> {
    let mut pad = vec![0x80];
    while (len + pad.len()) % 64 != 56 {
        pad.push(0);
    }
    pad.extend((8 * len as u64).to_le_bytes());
    pad
}

// The compression function: mix one 64-byte block into the state.
pub fn compress(state: State, block: &[u8; 64]) -> State {
    let (words, _) = block.as_chunks::<4>(); // sixteen little-endian words
    let mut s = state;
    for i in 0..64 {
        let [a, b, c, d] = s;
        // Each round of 16 steps has its own mixing function and word order.
        let (f, g) = match i / 16 {
            0 => ((b & c) | (!b & d), i),                // if b then c else d
            1 => ((d & b) | (!d & c), (5 * i + 1) % 16), // if d then b else c
            2 => (b ^ c ^ d, (3 * i + 5) % 16),          // parity of b, c and d
            _ => (c ^ (b | !d), (7 * i) % 16),
        };
        let sum = a
            .wrapping_add(f)
            .wrapping_add(constant(i))
            .wrapping_add(u32::from_le_bytes(words[g]));
        let new_b = b.wrapping_add(sum.rotate_left(SHIFTS[i / 16][i % 4]));
        s = [d, new_b, b, c];
    }
    // Feed forward: add the result to the state that came in.
    std::array::from_fn(|j| state[j].wrapping_add(s[j]))
}

// The Merkle-Damgard chain: starting from `state`, compress block after block.
pub fn hash_blocks(state: State, data: &[u8]) -> State {
    let (blocks, rest) = data.as_chunks::<64>();
    assert!(rest.is_empty(), "the data must be whole 64-byte blocks");
    blocks.iter().fold(state, compress)
}

// The digest is just the final state, written as little-endian words.
pub fn to_digest(state: State) -> [u8; 16] {
    let words = state.map(u32::to_le_bytes);
    words.as_flattened().try_into().unwrap()
}

// So anyone who sees a digest can read off the state that produced it.
pub fn to_state(digest: [u8; 16]) -> State {
    let (words, _) = digest.as_chunks::<4>();
    let a = words.iter().map(|x| u32::from_le_bytes(*x)).collect::<Vec<_>>();
    a.as_slice().try_into().unwrap()
}

// MD5: pad the message, then run the chain from the fixed initial state.
pub fn md5(msg: &[u8]) -> [u8; 16] {
    let padded = [msg, &padding(msg.len())].concat();
    to_digest(hash_blocks(INITIAL_STATE, &padded))
}
