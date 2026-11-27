// AES on an image, one block at a time: reads penguin.png and writes
// ecb-rust.png.
// Run from the repository root with: cargo run --bin aes_ecb

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Block};
use image::RgbImage;

fn main() {
    let img = image::open("penguin.png").expect("file not found").to_rgb8();
    let (w, h) = img.dimensions();
    let mut pixels = img.into_raw();
    // DELETE FROM HERE
    println!("Hello, world {}!", pixels.len() / 16);
    let key = b"YELLOW SUBMARINE";
    let cipher = Aes128::new_from_slice(key).unwrap();

    for chunk in pixels.chunks_mut(16) {
        let chunk2 : Vec<_> = chunk.iter().zip(key.iter()).map(|(x, y)| x ^ y).collect();
        let mut b = *Block::from_slice(&chunk2);
        cipher.encrypt_block(&mut b);
        chunk.copy_from_slice(&b);
    }
    // DELETE UP TO HERE
    RgbImage::from_raw(w, h, pixels)
        .expect("unchanged pixel count")
        .save("ecb-rust.png")
        .expect("failed saving image")
}
