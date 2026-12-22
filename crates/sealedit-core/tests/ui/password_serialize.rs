use sealedit_core::secret::password::Password;

fn main() {
    let password = Password::new("x".into());
    let _ = serde_json::to_string(&password);
}
