use sealedit_core::secret::password::Password;

fn main() {
    let password = Password::new("x".into());
    println!("{}", password);
}
