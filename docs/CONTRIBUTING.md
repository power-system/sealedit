# Contributing

## Security-Sensitive Code Guidelines

- **Zeroize policy**: All anti-optimization zeroing MUST delegate to `zeroize`. This project only writes wrappers + Drop order + constraint tightening. Self-implementing zeroing primitives or replacing `zeroize` is FORBIDDEN.
- `zeroize` is retained as the L0 ecosystem protocol layer; `argon2`, `chacha20poly1305`, `hkdf`, `sha2` internally depend on its `Zeroize`/`ZeroizeOnDrop` traits. Self-implementing would cause trait coherence split while the dependency tree would still contain `zeroize`.
- All cryptographic dependencies are declared in `[workspace.dependencies]`; crate-local `Cargo.toml` files reference them via `workspace = true`.
- `sealedit-core` MUST remain free of platform-specific dependencies (`rustix`, `windows-sys`, `libc`, `keyring`). Platform code lives in `sealedit-platform`.
