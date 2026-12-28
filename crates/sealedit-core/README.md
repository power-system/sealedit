# sealedit-core

Platform-independent core of `sealedit`: domain secret types, the frozen
v1 format codecs, crypto, keystore, key tree, carrier contract, memory
locker trait and error types.

- Domain secret types: `SecretBuf`, `SecretBytes`, `SecretStr`. The
  secret module is `#![forbid(unsafe_code)]`; erasure goes through
  `zeroize`.
- Format: file header codec and keystore/slot codecs per the frozen v1
  format; content AEAD registry (XChaCha20-Poly1305 wired, AES-256-GCM-SIV
  unsupported).
- Crypto: HKDF/KDF derivation, Argon2id slots, XChaCha20-Poly1305
  primitives.
- Key tree: seed walk with a depth bound.
- Traits: `Carrier` (plaintext handoff contract) and `MemoryLocker`.
- `sealedit-core` has zero platform dependencies.
