use sealedit_core::password::Password;

fn main() {
    let password = Password::new("x".into());
    let _copy = password.clone();
}
