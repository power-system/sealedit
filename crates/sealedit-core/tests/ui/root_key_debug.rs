use sealedit_core::types::RootKey;

fn main() {
    let key = RootKey::new([0u8; 32]);
    println!("{:?}", key);
}
