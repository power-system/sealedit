# Sealedit - Design

Entry brief for coding agents (OpenCode, Claude Code, and similar). Read this before editing anything in the repository. Normative format details live in `FORMAT.md`; security policy in `SECURITY.md`; contribution rules in `CONTRIBUTING.md`. Behavioral rules for agents live in root `AGENTS.md`, not here.

All repository content — code, comments, docs, commit messages — is English only.

## 1. What it is

`sealedit` is a CLI for transparent file encryption and decryption with external editor integration. It does **not** implement an editor. It decrypts a file into a memfd-backed plaintext carrier, invokes an external editor process on that carrier, then re-encrypts. The editor process never sees key material.

Unlock flow: read password → Argon2id → HKDF → unwrap a 32-byte root key from a keystore slot → walk the hierarchical key tree → decrypt content → hand the plaintext fd to the external editor → re-encrypt with a fresh nonce and incremented `generation`.

## 2. Key hierarchy (dynamic derivation tree)

```text
password ──Argon2id(salt, params)──▶ PK (SecretBytes<32>, never persisted)
                                     │
   HKDF(salt = slot.salt || slot_type, info = "sealedit-wrap-key-v1") ──▶ wrap_key (distinct per slot)
                                     │
        XChaCha20-Poly1305 wraps root_key (random 24B nonce, 48B output)
                                     ▼
           wrapped_root_key (48B, wrapped_len = 48, stored in keystore slot)
                                     │
     ┌─────────────── unlock closure (root_key: SecretBytes<32>, short-lived) ───────────────┐
     │  PK + wrapped_root_key → root_key                                                     │
     │  root_key → walk path with HKDF(salt = seed, info = "sealedit-node-key-v1")           │
     │            → parent_node_key                                                          │
     │  derive leaf_node_key_old (read file header) and leaf_node_key_new (pre-generated)    │
     │  root_key zeroized on closure exit; leaf_old zeroized right after decryption          │
     └───────────────────────────────────────────────────────────────────────────────────────┘
                                     │
            during edit: only leaf_node_key_new stays live (unused)
                                     │
       AEAD(aead_id, leaf_node_key_new, fresh content_nonce) → ciphertext + tag
```

**Key properties (including new specifications in this version)**:

- **Dynamic tree**: `node_key` derivation at arbitrary depth; all nodes are homogeneous; `node_key = HKDF(parent_key, salt = seed, info = "sealedit-node-key-v1")`.
- **Per-slot independent `wrap_key`**: `derive_wrap_key(pk, slot_salt, slot_type)`. Acceptance: the same `PK` with different `slot_salt`/`slot_type` MUST yield different `wrap_key`s for the two slots, so multiple slots sharing one password do not rely on algorithmic margin for separation.
- **Nonce safety preconditions are a specification requirement (`FORMAT.md` / `SECURITY.md`)**: each wrap nonce is generated randomly by `OsRng` and MUST NOT be reused; at most 2^64 encapsulations per key at a 2^-32 collision probability. `change-password` uses a fresh salt each time → naturally derives a fresh `wrap_key`.
- **HKDF one-wayness**: Grover's algorithm gives only a quadratic speedup against 256-bit symmetric keys, so effective strength is ≥128 bits; **symmetric AEAD needs no "post-quantum replacement"**. The quantum risk surface is in KEM/signatures (see the `slot_type` semantics in `FORMAT.md` §5.2).
- **Single-version lifetime of `leaf_node_key_new`**: its value is **reducing key value**, not stopping an attacker who can read process memory (that attacker can read the memfd plaintext directly). This distinction must be stated explicitly so readers do not overestimate the guarantee.
- **Compromise blast radius of a `node_key`** = that node and its entire subtree; therefore caching `parent_node_key` requires an epoch invalidation protocol (epoch-aware cache invalidation; `sealedit-cache`, T13).

## 3. Toolchain and manifest

- Rust 1.100.1, `edition = "2024"`, `resolver = "3"`, `rust-version = "1.100"` (MSRV-aware resolution).
- `[workspace] members = ["crates/*"]`. All versions and features are declared once in `[workspace.dependencies]`; every crate references them with `.workspace = true`.
- Root `[package] sealedit` is the bin (`src/main.rs`). `[workspace.package]` holds version, edition, rust-version, repository, authors, license. `description`, `keywords`, `readme` stay in the root `[package]` only.
- `license = "MIT OR Apache-2.0"`, `repository = "https://github.com/power-system/sealedit"`.

Exact dependency versions in `[workspace.dependencies]` (authoritative source is root `Cargo.toml`):

- Crypto: `chacha20poly1305` 0.11.0, `argon2` 0.6.0, `hkdf` 0.13.0, `sha2` 0.11.3, `zeroize` 1.9.2, `rand` 0.10.5, `thiserror` 2.0.21
- Encoding (pre-declared): `base64` 0.22, `serde_json` 1
- Dev (pre-declared): `criterion` 0.5 (`default-features = false`), `trybuild` 1

## 4. Workspace layout (crate level only)

```text
Cargo.toml                      workspace root + root package `sealedit`
src/main.rs                     CLI entry (bin)
crates/sealedit-core/           format, crypto, keystore, types, errors, domain secret types
crates/sealedit-platform/       mlock, file locking, optional securemem backend
crates/sealedit-carrier/        memfd / platform plaintext carriers, editor handoff
crates/sealedit-editor/         external editor spec, spawn rules, tmpdir handling
crates/sealedit-cache/          key cache implementation (epoch-aware)
crates/sealedit-agent/          protocol, server and client for the agent path
FORMAT.md                       frozen v1 format specification (normative)
SECURITY.md                     zeroize policy and erasure contract
CONTRIBUTING.md                 security-sensitive code guidelines
README.md
docs/DESIGN.md                  this file
docs/TASK_PLAN.md               task queue for coding agents
```

Dependency direction is one-way: `sealedit-core` defines traits; `sealedit-platform`, `sealedit-carrier`, `sealedit-cache` implement them; the CLI injects implementations at startup. `sealedit-core` never depends on a platform crate.

## 5. Hard invariants

- `sealedit-core` has **zero platform dependencies**: no `libc`, `rustix`, `windows-sys`, `keyring`, no `[target.'cfg(...)'.dependencies]`, no cfg-gated platform code. Verified with `cargo tree -p sealedit-core`.
- `zeroize` 1.9.2 is the L0 protocol layer. It is **never reimplemented or replaced**; anti-optimization zeroing is delegated to it. Exactly one `zeroize` version may appear in the tree. `argon2`, `chacha20poly1305`, `hkdf`, `sha2` share its `Zeroize` / `ZeroizeOnDrop` traits.
- `secrecy` is **not** a dependency. Domain secret types are implemented locally.
- `secbits` is **not** a dependency; at most an optional feature backend inside `sealedit-platform`.
- `unsafe` is confined to `sealedit-platform` and carrier platform implementations. The secret module is `#![forbid(unsafe_code)]`. Under edition 2024 `unsafe_op_in_unsafe_fn` is warn-by-default: use explicit `unsafe {}` blocks inside `unsafe fn`.
- `rg 'Zeroizing|zeroize\(' crates/sealedit-core/src` must resolve to `crates/sealedit-core/src/secret/` only. Erasure call-site coverage is checked against the A3/A4/A7/A8/A10 defect classes.
- **Erasure contract**: `zeroize`-owned values are erased by `zeroize`; secbits-owned pages are erased by secbits' own `Drop`. The two paths never cross-call. Never call `.zeroize()` on a secbits NOACCESS page; under `mprotect` semantics that faults with SIGSEGV. The two zeroings are complementary: secbits erases its mmap pages, `zeroize` erases Rust heap/stack values and third-party crate internal state.
- **v1 format is frozen (G1)**. The 49-byte fixed header prefix, slot field widths, byte order and AAD formulas are frozen; `content_nonce` width is `nonce_len(aead_id)` from the `FORMAT.md` §5.1 table, making it the only variable-width field. Any change to a fixed field, width, byte order or AAD formula requires a v2 migration, never an in-place edit; adding an `aead_id` table row with explicit `nonce_len`/`tag_len` is additive. `FORMAT.md`, `tests/format_vectors.rs` and later `docs/vectors/*.json` must agree byte-for-byte; JSON vectors are produced by `docs/vectors/generate_vectors.rs`, never hand-written.
- Gates: G1 format freeze, G2 security regression, G3 release, G4 external evidence. G4 does not block the v1 release; it only gates public claims backed by the external audit and published test vectors.
- Excluded from v1, do not add: chunked/streaming content encryption, `unshare`/`seccomp` editor sandbox, key splitting against old slots, multi-device keystore sync, self-written zeroing primitives, platform dependencies in `sealedit-core`.

## 6. Crypto and format essentials

- Argon2id default profile: 64 MiB (`m_cost = 65_536` KiB), `t_cost = 3`, `p_cost = 4`.
- `PK = Argon2id(password, salt, m_cost, t_cost, p_cost)`; `wrap_key = HKDF(PK, salt = slot.salt || slot_type, info = "sealedit-wrap-key-v1")`; `node_key = HKDF(parent_key, salt = seed, info = "sealedit-node-key-v1")`. HKDF-SHA256, 32-byte output. `wrap_key` is bound to one slot.
- Content AEAD XChaCha20-Poly1305: 24-byte nonce, 16-byte tag. Nonces are random and never reused; the 192-bit nonce space gives roughly 2^64 messages per key at a 2^-32 collision probability.
- Encrypted file header (`49 + nonce_len` B): `magic(7)` = `53 45 44 49 54 31 00` (ASCII `SEDIT1` + NUL) `|| version(1) || aead_id(1) || generation u64 BE(8) || parent_node_seed(16) || leaf_node_seed(16) || content_nonce(nonce_len)`. `aead_id` selects the content algorithm and its lengths: `0x01` XChaCha20-Poly1305 has `nonce_len = 24`, `tag_len = 16` (73-byte header); `0x02` AES-256-GCM-SIV has `nonce_len = 12`, `tag_len = 16` (61-byte header). Body: `ciphertext || tag(tag_len)`. `content_aad` is the header itself (`49 + nonce_len` bytes).
- Keystore header (17 B): `magic(7)` = `53 45 41 4c 4b 45 59` (ASCII `SEALKEY`) `|| version(1) || slot_count(1) || revision u64 BE(8)`.
- Key slot (114 B): fixed 12-byte slot header `version(1) || revision(8, BE) || slot_type(1) || slot_index(1) || slot_count(1)` followed by `salt(16) || m_cost(4) || t_cost(4) || p_cost(4) || nonce(24) || wrapped_len(2, BE, MUST be 48) || wrapped_root_key(48)` = 32-byte key plus 16-byte tag. The header is always decoded first; `slot_type` determines the body layout and the `slot_aad` composition.
- Slot AAD (64 B for `slot_type = 0x01`): `slot_header(12) || nonce(24) || salt(16) || m_cost(4) || t_cost(4) || p_cost(4)`, with the 12-byte header copied verbatim. Because `revision`, `slot_index` and `slot_count` are authenticated, any keystore change requires re-wrapping every slot; `revision` also invalidates cached entries.
- Two disjoint id spaces: `aead_id` in the file header identifies the content AEAD; `slot_type` in the slot header identifies the slot scheme (body and AAD). Content `aead_id`: `0x01` = XChaCha20-Poly1305 (24-byte nonce, 16-byte tag); `0x02` = AES-256-GCM-SIV (12-byte nonce, 16-byte tag); `0x03` is slot-only. Slot `slot_type`: `0x01` = Argon2id password slot wrapped with XChaCha20-Poly1305; `0x02` = reserved AES-256-GCM-SIV (12-byte nonce); `0x03` = **hybrid encapsulation slot (ML-KEM-768 + XChaCha20-Poly1305)**, never described as a "post-quantum AEAD". KEM identifiers belong in `slot_type`, not the content `aead_id` space.
- Invariant chain: `aead_id` change ⇒ `nonce_len`/`tag_len` change ⇒ AAD change ⇒ tag fails.
- AEAD integrity does not stop whole-file rollback: `generation` is in header + AAD and an anti-rollback record is required at runtime. `revision` invalidates cached entries (epoch-aware cache).
- `MAX_NODE_DEPTH = 32`, `MAX_PLAINTEXT_BYTES = 256 MiB` (`268_435_456`).

## 7. Domain secret types (`sealedit-core`)

- `SecretBytes<const U: usize>` (`Zeroizing<[u8; U]>`) in `secret/bytes.rs`; `SecretBytes<32>` covers `PK`, `wrap_key`, node keys and root keys, and 16-byte node seeds use `SecretBytes<16>`. No `Debug`, no `Clone`. S10.1 `mlock` hook attaches via `as_bytes()` with no platform dependency in core.
- `SecretBuf` (`Zeroizing<Vec<u8>>`) in `secret/buf.rs`: `with_capacity(n)` allocates once; `append` returns `Err` rather than reallocating. `zeroize` 1.9.x erases the full `Vec` capacity including spare capacity, but cannot erase an older buffer left behind by a prior realloc.
- `SecretStr` (`Box<str>` + manual `Drop`) in `secret/str.rs`: no `Clone` / `Display` / `Deref` / `AsRef` / `Serialize` / `Deserialize`; `new(String)` → `into_boxed_str()` with no intermediate copy; `with_password(|&str| ...)` scope access so the `&str` cannot escape the closure; redacted `Debug` output `SecretStr([REDACTED])`; implements `Zeroize` / `Drop` / `ZeroizeOnDrop` with `zeroize()` via `self.0.as_mut().zeroize()`.

## 8. Current state

S0.1–S0.5 are implemented: workspace and crate skeleton; unified dependency and feature declaration with policy docs; `error.rs` and `types.rs`; frozen `FORMAT.md` plus `tests/format_vectors.rs` (tag `format-v1`); the `secret/` module with trybuild compile-fail cases. The CLI provides `init`, `edit`, and `reset-slot`, backed by `config.json` (keystore path, revision, default slot, slot descriptions, seed tree and default editor) and `keystore.bin` with the registered Argon2id password slot (`slot_type = 0x01`).

`reset-slot` lists slots by index and description, prompts for a slot index and old/new/confirmed passwords, unwraps the root key once into an mlock'd `SecretBytes<32>`, and re-wraps that same root key with the new password using a fresh salt and nonce. It keeps `revision`, `slot_count`, and slot indices unchanged so other slots remain authenticatable, and atomically replaces `keystore.bin` only after the new private file is written and synced. Key cache, rotation journal, benchmarks and release gates are the remaining implementation areas. This section is a snapshot, not a task list; tasks come only from the current user instruction via `docs/TASK_PLAN.md`.
