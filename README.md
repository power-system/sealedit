# sealedit

Transparent file encryption with external editor integration.

`sealedit` is a CLI for transparent file encryption and decryption with
external editor integration. It does not implement an editor. It decrypts
a file into a memfd-backed plaintext carrier, invokes an external editor
process on that carrier, then re-encrypts. The editor process never sees
key material.

## Installation

Requirements: Rust 1.100 or newer (the repository pins 1.100.1 via
`rust-toolchain.toml`).

Install the `sealedit` CLI from crates.io (once published):

```sh
cargo install sealedit
```

Or build from source:

```sh
git clone https://github.com/power-system/sealedit
cd sealedit
cargo build
```

The workspace crates (`sealedit-core`, `sealedit-platform`, `sealedit-carrier`,
`sealedit-editor`, `sealedit-cache`) are published as libraries; add them
to a crate with `cargo add sealedit-core` (and so on).

## Usage

```sh
# Initialize once: creates config.json (with default_editor) and keystore.bin
# in the OS config directory / sealedit.
sealedit init

# Edit an encrypted file (or create it if it does not exist): the password is
# prompted without terminal echo, and the editor comes from config.json's
# default_editor (falling back to SEALEDIT_EDITOR, VISUAL, or EDITOR).
sealedit edit secret.sedit

# Override the configured editor for one edit.
sealedit edit secret.sedit --editor "vim -u NONE"

# Reset one keystore slot's password without changing the root key.
sealedit reset-slot
```

### `init`

Creates the config directory (default: the OS config directory, e.g.
`~/config/sealedit`), prompts for the password twice without terminal
echo, and writes `keystore.bin` and `config.json` as private files
(mode `0600`). The default editor recorded in `config.json` comes from
`SEALEDIT_EDITOR`, `VISUAL` or `EDITOR`, falling back to `vim`.

### `edit`

Prompts for the password without terminal echo, unlocks the keystore
root key, decrypts the file (or creates a new encrypted file if it does
not exist), hands the plaintext to the external editor through a
memfd-backed carrier, then re-encrypts with a fresh nonce and an
incremented `generation`. If the target basename lacks the `.sealed`
suffix, the edited file is stored with it; the editor sees the basename
without it. Only terminal editors are allowed: GUI editors, shells/
interpreters and unknown programs are rejected.

### `reset-slot`

Lists each keystore slot's index and description from `config.json`, then
prompts for a slot index, the slot's old password, a new password, and a
confirmation (all without terminal echo). The old password unwraps the root
key, which is immediately re-wrapped with the new password into the same slot
using fresh salt and nonce. Every other slot stays valid: the keystore revision
and slot indices are unchanged, and the replacement is written to a private
temporary file and atomically swapped in only after it is fully synced, so a
failure never damages the existing keystore.

`rotate-root-key` is not implemented yet.

## How data stays safe

### Key hierarchy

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

For the full derivation rules and key properties, see the
[design document](docs/DESIGN.md#2-key-hierarchy-dynamic-derivation-tree).

### Cryptography

- The password is stretched with Argon2id (64 MiB, 3 passes, 4 lanes) into a
  password key that is never written to disk. Per-slot HKDF-SHA256 derives a
  distinct `wrap_key` (`slot.salt || slot_type`) that unwraps the root key;
  tree node keys are derived with HKDF as needed (`MAX_NODE_DEPTH = 32`).
- Content is encrypted and authenticated with XChaCha20-Poly1305 (random
  24-byte nonce, 16-byte tag). The entire header — version, algorithm id,
  generation, seeds and nonce — is the AAD, so tampering with any header byte
  fails authentication. Nonces are never reused under one key.
- The v1 format is frozen and machine-checked against fixed test vectors;
  changing a layout, width or AAD formula requires a v2 migration.

### Engineering

- Plaintext lives only in an anonymous, `CLOEXEC` memfd capped at 256 MiB.
  The carrier keeps no heap copy, seals the memfd before readback, verifies
  a SHA-256 digest, and truncates it on drop. The editor receives the file
  descriptor, never key material.
- Only allowlisted terminal editors may run: GUI editors, shells,
  interpreters, unknown binaries and shell metacharacters in arguments are
  rejected, and relative `PATH` entries are ignored so a writable directory
  cannot shadow the editor.
- Secrets use local `zeroize`-backed types that erase on drop and are pinned
  with `mlock` where available (lock failures are reported, never ignored).
  `sealedit-core` has no platform dependencies.
- A sidecar file lock is held across the whole edit session to serialize
  concurrent edits.

### Limits

- AEAD integrity does not stop whole-file rollback; `generation` is
  authenticated in the header, and a runtime anti-rollback record is required
  by the design (not yet enabled by default).
- Short-lived leaf keys reduce the value of any single key, but cannot stop an
  attacker who can read process memory — that attacker can read the memfd
  plaintext directly. Editor sandboxing (`unshare`/`seccomp`) is out of scope
  for v1.
- v1 has not yet had an external audit (G4). Report security issues privately
  as described in [docs/SECURITY.md](docs/SECURITY.md).

## Crates

- `sealedit-core` — domain types, frozen v1 format, crypto, keystore, key tree
- `sealedit-platform` — mlock/filelock backends
- `sealedit-carrier` — memfd plaintext carriers
- `sealedit-editor` — editor spec, spawn rules, tmpdir isolation
- `sealedit-cache` — key cache (placeholder)

## Documentation

- [Design](docs/DESIGN.md) — architecture, key hierarchy, invariants, and crypto essentials
- [Format specification](docs/FORMAT.md) — frozen v1 format (normative)
- [Task plan](docs/TASK_PLAN.md) — task queue for coding agents
