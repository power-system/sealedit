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

`rotate-root-key` is not implemented yet.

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
