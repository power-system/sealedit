# Sealedit — Task Plan for Coding Agents

Planning artifact only. It is not a behavioral contract and does not authorize any action by itself.

## 0. Precedence

- Root `AGENTS.md` is the single source of truth for agent behavior and overrides anything in this file.
- Direct user instructions in the current conversation take precedence over this plan and over root `AGENTS.md`.
- `docs/DESIGN.md` is design context, not agent behavior rules. `docs/FORMAT.md` is normative for the v1 format; `docs/SECURITY.md` and `docs/CONTRIBUTING.md` are normative for policy. If a detail here conflicts with `Cargo.toml` or `docs/FORMAT.md`, those win; mention the conflict in your final response.
- A deeper `AGENTS.md` inside a crate or subdirectory overrides the root file for files under that path. If instructions conflict, prefer the more specific one and mention the conflict in your final response.

## 1. Execution protocol

These are the root `AGENTS.md` rules turned into a working sequence. Do not paraphrase them from memory; follow this sequence for every task.

1. English only: code, `///` and `//!` docs, inline comments, README, docs, commit messages and agent-facing notes, even if the user communicates in another language.
2. One active task at a time. The user selects one entry from section 4; never treat section 4 as a batch to execute. A task is a single clear goal of 1–2 hours human-equivalent work. If it grows beyond 2 hours, stop, propose a breakdown into sub-tasks, wait for confirmation, then execute sub-tasks one by one.
3. Commit gate: never run `git commit` automatically or proactively. Before every commit: show the full `git diff`, propose a commit message, wait for explicit approval of both the diff and the message. If the user did not ask for a commit in the current task, do not suggest or perform one; the task ends at validation. The commit subjects in section 4 are templates for this gate, not a request to commit now. When a commit is authorized, a task produces exactly one commit — no unrelated refactors, standalone dependency bumps or formatting churn bundled in.
4. Prefer adding new code over modifying existing code. Reuse before writing: search the workspace for existing functions, types, traits and utilities that already cover the need; duplicating logic is prohibited.
5. Modifying an existing file requires explicit approval BEFORE editing: explain why the modification cannot be avoided, describe exactly what will change, then wait. Preserve existing module structure, naming and error-handling style unless the task explicitly calls for changing them.
6. Dependencies: shared deps live in root `[workspace.dependencies]`; crate manifests use `workspace = true`. Never edit `Cargo.lock` directly. Before adding a new dependency, check whether an existing workspace dependency already provides the needed functionality. A declaration needed by the task's single goal is in scope; a standalone version bump is not.
7. Toolchain and lints: no `rust-toolchain.toml`, `rustfmt.toml` or `.clippy.toml` exists in the repo; do not add, change or relax one to make a change pass. `rustfmt` owns mechanical layout; no formatter-skip attributes. Clippy is `-D warnings`: fix warnings; if an exception is approved use `#[expect(lint, reason = "...")]` with a concrete reason, never a bare `#[allow]`. If a lint looks genuinely wrong at a call site, stop and ask.
8. After every Rust change, run and pass from the workspace root:

```bash
cargo fmt --all
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
```

   Then run the task's targeted acceptance from section 4. These three commands are authoritative: earlier design notes that listed weaker validation commands are superseded, and the targeted checks are additional, never replacements.
9. When scope is ambiguous, ask rather than guess. Do not start anything in section 7 before its decision is confirmed.

## 2. Snapshot

S0.1–S0.5 landed: workspace plus six crates plus the root bin; unified `[workspace.dependencies]` with policy docs; `error.rs` and `types.rs`; frozen `FORMAT.md` with `tests/format_vectors.rs` (tag `format-v1`); the `secret/` module with trybuild compile-fail cases. CLI `init`, `edit` (with config revision, slot descriptions, `default_slot`, `.sealed` suffix and configured editor), and `reset-slot` are implemented. This is a snapshot, not a task list; tasks come only from the current user instruction.

## 3. Constraints (pointers only)

Format widths, byte order, AAD formulas, algorithm ids, KDF info strings, constants and dependency versions are deliberately not repeated here. Read `FORMAT.md`, `docs/DESIGN.md`, `SECURITY.md`, `CONTRIBUTING.md` and root `Cargo.toml`. Three boundaries that change what you are allowed to write:

- `sealedit-core` has zero platform dependencies; define a trait in core, implement it in `sealedit-platform`; verify with `cargo tree -p sealedit-core`.
- `zeroize` 1.9.2 is never reimplemented or replaced; exactly one version may appear in the tree; `rg 'Zeroizing|zeroize\(' crates/sealedit-core/src` must resolve to `crates/sealedit-core/src/secret/` only.
- `unsafe` stays in `sealedit-platform` and carrier platform implementations; the secret module is `#![forbid(unsafe_code)]`; under edition 2024 use explicit `unsafe {}` blocks inside `unsafe fn`.

Excluded from v1, do not add: chunked/streaming content encryption, `unshare`/`seccomp` editor sandbox, key splitting against old slots, multi-device keystore sync, self-written zeroing primitives, `secrecy`, `secbits` as a default backend, platform dependencies in `sealedit-core`.

## 4. Task queue

Each entry below is one goal, 1–2 hours, one authorized commit, and section 1.8 validation plus its targeted acceptance. `Files` is `new` for additive work, or `modifies: <paths>` which triggers section 1.5 approval before editing.

- [x] **T01** — CLI dispatcher: replace the skeleton `main` with a clap subcommand dispatcher; `cargo run -- --version` still prints `sealedit 0.1.0`. Crate: root bin. Files: modifies `src/main.rs`; candidate dep `clap`. Commit: `feat(cli): add clap command dispatcher`. Acceptance: version output exact; root AGENTS.md validation.
- [x] **T02** — Argon2id password derivation into `SecretBytes<32>` PK using `Argon2Params`, rejecting unsupported params. Crate: `sealedit-core`. Files: new. Commit: `feat(core): derive password key with argon2id`. Acceptance: unit test with default params; PK is `SecretBytes<32>`.
- [x] **T03** — HKDF helpers for `wrap_key` and `node_key`, 32-byte output, fixed domain-separation info strings. Crate: `sealedit-core`. Files: new. Commit: `feat(core): add hkdf domain-separated derivation`. Acceptance: same PK with different slot salt yields different `wrap_key`.
- [x] **T04** — Content AEAD wrapper selected by `aead_id`: algorithm, `nonce_len`, `tag_len` and `content_aad` length (`49 + nonce_len`) derive from `aead_id`; `0x01` XChaCha20-Poly1305 is wired, `0x02` AES-256-GCM-SIV is dispatched as unsupported until its backend lands; integrity failure maps to `AuthFailed`. Crate: `sealedit-core`. Files: new. Commit: `feat(core): add content aead wrapper`. Acceptance: tampering any header byte fails authentication; unknown `aead_id` is `UnsupportedAead`.
- [x] **T05** — 64-byte `slot_aad` builder (12-byte `slot_header` copied verbatim) plus slot wrap/unwrap of the 48-byte `wrapped_root_key`; `wrapped_len != 48` is a hard error. Crate: `sealedit-core`. Files: new. Commit: `feat(core): add slot aad and wrapping`. Acceptance: tamper matrix over every AAD component maps to `AuthFailed`.
- [x] **T06** — File header codec with big-endian integers, magic, version and AEAD checks; header length is `49 + nonce_len(aead_id)` from the section 5.1 table (`73` bytes for `0x01`, `61` for `0x02`). Crate: `sealedit-core`. Files: new. Commit: `feat(core): add file header codec`. Acceptance: `UnsupportedVersion`, `UnsupportedAead`, byte-for-byte round trip against `format_vectors`.
- [x] **T07** — 17-byte keystore header and 114-byte header-first slot codec (12-byte `slot_header`, dispatch by `slot_type`). Crate: `sealedit-core`. Files: new. Commit: `feat(core): add keystore codec`. Acceptance: round trip against `format_vectors`; empty slots map to `NoSlot`.
- [x] **T08** — Key-tree walk from root through parent and leaf seeds, depth bounded by `MAX_NODE_DEPTH`. Crate: `sealedit-core`. Files: new. Commit: `feat(core): add key tree walk`. Acceptance: `NodePathMissing`, `InvalidNodePath`, depth-32 boundary.
- [x] **T09** — `MemoryLocker` trait in core; `filelock` and `mlock` backends in platform, with startup capability injection. Crates: `sealedit-core`, `sealedit-platform`. Files: new; modifies `src/main.rs` for injection. Commit: `feat(platform): add filelock and mlock backends`. Acceptance: lock failure is reported, never silent; `cargo tree -p sealedit-core` stays clean.
- [x] **T10** — `Carrier` trait plus memfd carrier, direct plaintext write, `MAX_PLAINTEXT_BYTES` guard, seal and readback check. Crates: `sealedit-core`, `sealedit-carrier`. Files: new. Commit: `feat(carrier): add memfd plaintext carrier`. Acceptance: over-limit plaintext rejected; no extra plaintext copy retained.
- [x] **T11** — External editor spec and spawn rules, GUI editor rejection, tmpdir isolation. Crate: `sealedit-editor`. Files: new. Commit: `feat(editor): add editor spec and spawn rules`. Acceptance: rule-table tests for accepted and rejected editors.
- [x] **T12** — `edit` end-to-end flow: unlock, carrier handoff, external editor, re-encrypt with fresh nonce and incremented `generation`. Crate: root bin. Files: new subcommand module; modifies dispatcher. Commit: `feat(cli): add edit flow`. Acceptance: ordering constraint in section 6; full round trip preserves plaintext.
- [x] **T12a** — `reset-slot` interactive subcommand: prompt slot index with description, reset according to slot type (Argon2 `0x01` implemented), unwrap the root key with the old password and re-wrap it into the same slot with the new password in one step, minimize root-key exposure, and keep the old keystore intact until the new one is created. Crate: root bin. Files: new `src/reset_slot.rs`, `tests/reset_slot_flow.rs`; modifies `src/main.rs`, `src/lib.rs`, `README.md`. Commit: `feat(cli): add reset-slot command`. Acceptance: root key preserved, other slots and config valid, failed resets leave `keystore.bin` byte-identical, no leftover temp or lock files.
- [ ] **T13** — Epoch-aware cache implementing the core `Cache` trait; `CachedEntry.epoch` bound to keystore `revision`. Crate: `sealedit-cache`. Files: new. Commit: `feat(cache): add epoch-aware key cache`. Acceptance: bumping `revision` invalidates stale entries.
- [ ] **T14** — Three-state rotation journal with recoverable resume. Crate: `sealedit-core`. Files: new. Commit: `feat(core): add resumable rotation journal`. Acceptance: resume succeeds from each of the three states.
- [ ] **T15** — `rotate-root-key` with `--estimate`, `--dry-run` and parallel processing. Crate: root bin. Files: new subcommand module; modifies dispatcher; candidate dep `rayon`. Commit: `feat(cli): add resumable root key rotation`. Acceptance: estimate agrees with dry run; journal resume honored.
- [ ] **T16** — G2 `security_regression` suite: AAD tamper matrix, erasure call-site coverage against A3/A4/A7/A8/A10, secbits/zeroize contract child-process test, fuzz corpora in CI. Workspace `tests/`. Files: new. Commit: `test(security): add g2 regression suite`. Acceptance: `cargo test --workspace`; grep erasure audit face resolves to `crates/sealedit-core/src/secret/` only.
- [ ] **T17** — Criterion baselines for unlock and AEAD paths plus CI regression guard. `benches/`. Files: new; `criterion` already pre-declared. Commit: `bench: add criterion unlock and aead baselines`. Acceptance: baselines recorded and CI guard active.
- [ ] **T18** — G4 evidence layer — phase placeholder, NOT one task. Expand into seven one-goal tasks before starting: safety-precondition spec, `docs/security-argument.md`, public KAT plus generator, constant-time audit plus fuzz targets, `scripts/verify-vectors.sh`, external review closure, `scripts/g4-gate.sh`. Files: new; `fuzz/` kept out of the main workspace via `exclude`. Commit: one subject per expanded task. Acceptance: `g4-gate.sh` passes; G4 never blocks the v1 release.

T18 expansion is itself a breakdown proposal: wait for confirmation before writing code, per section 1.2.

## 5. Dependency candidates

`base64`, `serde_json`, `criterion` and `trybuild` are already pre-declared in `[workspace.dependencies]` — reuse them. Candidates below require the section 1.6 check against existing workspace dependencies first, and are declared in root `[workspace.dependencies]` within the task that first uses them, never in a separate commit.

- `clap` — first used by T01 (CLI dispatcher)
- `tempfile` — first used by T10 / carrier atomic paths (verify no existing utility covers it)
- `rayon` — first used by T15 (rotation parallelism)
- `libc`, `windows-sys` — first used by T09 (`sealedit-platform` only; never `sealedit-core`)
- `subtle` — first used by T18 constant-time audit (only if a hand-written comparison is unavoidable; the AEAD crate already compares tags internally)

## 6. Ordering constraints

- `FORMAT.md` is frozen (G1). The fixed header prefix (49 bytes), slot field widths, byte order and AAD formulas are frozen; `content_nonce` width is `nonce_len(aead_id)` and new `aead_id` table rows are additive. Any change to a fixed field, width, byte order or AAD formula requires a v2 migration, never an in-place edit. `FORMAT.md`, `tests/format_vectors.rs` and later `docs/vectors/*.json` must agree; JSON vectors come from the generator, never hand-written.
- T09 (file lock) must land before T12 (`edit` flow).
- T04, T05, T06, T07 precede T12; T14 precedes T15; T16 follows T05 and the secret module; T18 follows G3.
- Gates: G1 format freeze, G2 security regression, G3 release, G4 external evidence. G4 does not block the v1 release; it only gates claims backed by the external audit and published test vectors.

## 7. Open decisions — do not start without confirmation

- Whether `--anti-rollback` is enabled by default; it changes the rollback-db single point and multi-device sync semantics. `generation` is already in the header and AAD.
- Relocation of `FORMAT.md`, `SECURITY.md` and `CONTRIBUTING.md` into `docs/`. Unresolved: `tests/format_vectors.rs` uses `include_str!` on a file outside the `sealedit-core` package, so a move must first shift document-versus-vector checking to `scripts/verify-vectors.sh`, otherwise `cargo publish --dry-run -p sealedit-core` breaks. Do not perform the relocation as part of any task in section 4.
- Whether the optional `secbits` securemem backend proceeds; it is currently excluded.
- Whether a pinned `rust-toolchain.toml` is introduced; none exists today.
- Per-crate `description`, `keywords` and `readme` values needed by `cargo publish --dry-run -p sealedit-core` (root `[package]` holds its own values).

