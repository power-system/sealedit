# Security Policy

## Zeroize Policy

All anti-optimization zeroing MUST delegate to `zeroize`. This project only writes wrappers + Drop order + constraint tightening.

- `zeroize` 1.9.2 is retained as the **L0 protocol layer**: it provides `Zeroize`/`ZeroizeOnDrop` traits used internally by `argon2`, `chacha20poly1305`, `hkdf`, `sha2`. Self-implementing would cause trait coherence split and duplicate audit surface while `zeroize` would still be pulled into the tree by third-party crates.
- `zeroize` itself is zero-dependency, `no_std`, no FFI — it does **not** violate the `sealedit-core` zero-platform-dependency invariant.
- Memory locking (`mlock`) is handled by `sealedit-platform` as an optional backend; `zeroize` handles value erasure, `sealedit-platform` handles page protection — two orthogonal layers, never crossed.

## Erasure Contract

- Values owned by `zeroize` are erased by `zeroize`.
- `crates/sealedit-core/src/secret.rs`, `crates/sealedit-core/src/password.rs`, and `crates/sealedit-core/src/seed.rs` are the only erasure call sites in core. `rg 'Zeroizing|zeroize\(' crates/sealedit-core/src` must resolve to those three files only; `security_regression` checks erasure coverage against the A3/A4/A7/A8/A10 defect classes.

## Reporting

Report security issues privately to the maintainers. Do not open public issues for vulnerabilities.
