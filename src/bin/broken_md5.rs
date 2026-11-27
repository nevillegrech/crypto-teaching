// Length extension: forging a tag for the bad MAC MD5(key || message).
// Run with: cargo run --bin broken_md5
//
// A server authenticates request parameters with tag = MD5(key || params).
// The attacker sees one request with its tag and knows the length of the key,
// but not the key. They build a longer request, ending in parameters of their
// choice, and a tag that the server accepts. HMAC does not have this flaw.

use crypto_teaching::libmd5::{self, hash_blocks, padding, to_digest, to_state};
use md5::{Digest, Md5};
use std::collections::BTreeMap;

// ---- The server -------------------------------------------------------------

const SECRET_KEY: &[u8] = b"supersecretkey"; // known only to the server

// The bad MAC: hash the key followed by the message, using the md-5 crate.
fn mac(params: &[u8]) -> [u8; 16] {
    Md5::digest([SECRET_KEY, params].concat()).into()
}

// Handle a request: check the tag, then read the name=value parameters.
// When a name is repeated, the last value wins.
fn process_params(params: &[u8], tag: [u8; 16]) -> bool {
    println!("  params: {}", params.escape_ascii());
    println!("  tag:    {}", hex::encode(tag));
    if mac(params) != tag {
        println!("  rejected: invalid tag");
        return false;
    }
    let mut fields = BTreeMap::new();
    for pair in params.split(|&b| b == b'&') {
        if let Some(eq) = pair.iter().position(|&b| b == b'=') {
            fields.insert(&pair[..eq], &pair[eq + 1..]);
        }
    }
    for (name, value) in fields {
        let (name, value) = (name.escape_ascii(), value.escape_ascii());
        println!("  accepted: {name} = {value}");
    }
    true
}

// ---- The attacker -----------------------------------------------------------
// The attacker runs MD5 from a state of their choosing, using the hand-written
// MD5 in src/libmd5.rs.

// The attacker knows the key's length. If not, they try each likely length.
const KEY_LEN: usize = 14;

// From one request and its tag, build a longer request and a valid tag for it.
fn forge(params: &[u8], tag: [u8; 16], extension: &[u8]) -> (Vec<u8>, [u8; 16]) {
    todo!("do it")
}

fn main() {
    // The hand-written MD5 must agree with the md-5 crate at every length.
    for len in 0..200 {
        let msg: Vec<u8> = (0..len).collect();
        assert_eq!(libmd5::md5(&msg)[..], Md5::digest(&msg)[..]);
    }

    println!("Legitimate request");
    let params = b"count=10&lat=37.351&user_id=1&long=-119.827&waffle=eggo";
    let tag = mac(params);
    process_params(params, tag);

    println!("Forged request");
    let extension = b"&waffle=liege&user_id=10";
    let (forged_params, forged_tag) = forge(params, tag, extension);
    let accepted = process_params(&forged_params, forged_tag);
    println!("Forgery accepted: {accepted}");
}
