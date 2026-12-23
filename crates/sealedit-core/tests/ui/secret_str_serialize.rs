use sealedit_core::secret::str::SecretStr;

fn main() {
    let secret = SecretStr::new("x".into());
    let _ = serde_json::to_string(&secret);
}
