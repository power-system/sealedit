use sealedit_core::secret::Password;

fn main() {
    let password = Password::new("x".into());
    let _copy = password.clone();
}
