use sealedit_core::secret::SecretBytes;

fn main() {
    let key = SecretBytes::<32>::new([0u8; 32]);
    println!("{:?}", key);
}
