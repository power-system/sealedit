#[test]
fn secret_key_types_reject_debug_and_clone() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui/*.rs");
}
