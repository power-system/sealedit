# AGENTS.md — Rust Workspace

This file defines persistent rules for AI coding agents working in this repository. It is the single source of truth for agent behavior across tools that read `AGENTS.md`.

## Scope & Precedence

- This root `AGENTS.md` applies to the **entire Cargo workspace**.
- A deeper `AGENTS.md` inside a crate or subdirectory overrides this file for files under that path.
- **Direct user instructions in the current conversation always take precedence** over this file.
- If instructions conflict, prefer the more specific one and mention the conflict in your final response.

## Non-Negotiables

These rules apply to **every task**, without exception.

### 1. Documentation Language

- **All code documentation MUST be in English**: `///` doc comments, `//!` module docs, inline comments explaining non-obvious logic, README, and any agent-facing notes committed to the repo.
- Do not use another language in code documentation, even if the user communicates in that language.

### 2. Commit Confirmation

- **Never run `git commit` automatically or proactively.**
- Before every commit, you MUST:
  1. Show the full `git diff` of the change.
  2. Propose a commit message.
  3. Wait for explicit user approval for **both** the diff and the message.
- Only after receiving explicit confirmation may you commit.
- If the user did not ask for a commit in the current task, do not suggest or perform one.
- At the end of every task, include exactly one summary line in the completion report that can be used verbatim as a git commit message. Format: `commit: <subject>` on its own line, Conventional Commits, imperative mood, scope matching the primary crate or area touched (`core`, `cli`, `carrier`, `platform`, `editor`, `cache`, `deps`, `security`, `bench`), no body, no trailing period, preferably under 72 characters, English only.
- This line is a deliverable of the completion report, NOT a commit suggestion, NOT a request to commit, and NOT an authorization to run `git commit`. The commit gate above is unchanged: show the full `git diff`, propose the commit message, and wait for explicit approval of both before any commit.
- If the task ends at validation without a commit request, still include the line and stop. Do not run `git commit`, do not ask for approval, do not suggest committing.
- When the user later asks to commit, reuse this exact subject as the proposed commit message unless the user overrides it; do not invent a different wording.

### 3. One Task, One Commit

- **Each task produces exactly one commit.**
- A task is defined by a **single, clear goal** (e.g., "add `foo` parser", "fix `bar` panic on empty input").
- Do not bundle unrelated changes—refactors, dependency bumps, formatting churn—into the same commit.
- If a task turns out to span multiple goals, stop, propose a breakdown, and handle each goal as its own task with its own commit.

### 4. Task Scope & Complexity

- A single task should require **1–2 hours of human-equivalent work**.
- If a task appears larger than that, **propose a breakdown into sub-tasks before writing code**, wait for confirmation, then execute sub-tasks one by one—each with its own commit.
- When scope is ambiguous, ask rather than guess.

### 5. Code Modification & Reuse

- **Adding new functionality: prefer adding new code over modifying existing code.**
- **Reuse before writing.** Search the workspace for existing functions, types, traits, or utilities that already cover the need. Duplicating logic is prohibited.
- **Modifying existing code requires confirmation.** If a modification is unavoidable (e.g., an existing API cannot express the new requirement, a trait bound must be adjusted), you MUST:
  1. Explain why the modification cannot be avoided.
  2. Describe exactly what will change.
  3. Wait for explicit user approval before editing.
- Preserve existing module structure, naming, and error-handling style unless the task explicitly calls for changing them.

## Rust Workspace Rules

### Toolchain & Edition

- Use the repository's pinned toolchain. **Do not change `rust-toolchain.toml`** unless the task explicitly requires it.
- Respect `rustfmt.toml` and `.clippy.toml`. Do not relax lint, formatting, feature, or CI configuration to make a change pass.

### Dependency Management

- **Shared dependencies live in `[workspace.dependencies]` at the workspace root.** Crate-level `Cargo.toml` files should reference them with `workspace = true` rather than repeating versions.
- Do not edit `Cargo.lock` directly. Let Cargo resolve it.
- Before adding a new dependency, check whether an existing workspace dependency already provides the needed functionality.
- Prefer workspace-level version consistency; avoid introducing a second version of a crate already present in the dependency graph unless there is a documented reason.

### Formatting & Linting

- **Formatting**: let `rustfmt` own mechanical layout. Do not add formatter-skip attributes to force a competing style.
- **Clippy**: all lints are treated as errors at `-D warnings`. Fix warnings; do not silence them with `#[allow(clippy::…)]` unless there is a documented, approved reason.
- If a lint appears genuinely wrong for a specific call site, **stop and ask** rather than adding `#[allow]` speculatively.
- If an exception is unavoidable, use `#[expect(lint, reason = "...")]` with a concrete reason—not bare `#[allow]`.

### Validation (after every Rust change)

After any Rust code change, run and pass the following from the **workspace root**:

```bash
cargo fmt --all
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
```

## Project Context

This section is an index, not a specification. Do not restate the documents below inside this file.

- `docs/DESIGN.md` — project design context: what it is, crate map, crypto/format essentials, hard invariants, implementation snapshot.
- `docs/FORMAT.md` — normative frozen v1 format. Read it before touching any header, keystore or crypto code. Never edit the layout in place; a field, width, byte-order or AAD change requires a v2 migration.
- `docs/SECURITY.md` — zeroize policy and erasure contract.
- `docs/CONTRIBUTING.md` — security-sensitive code guidelines.
- `docs/TASK_PLAN.md` — task queue and open decisions for coding agents.

Three boundaries that belong here because they change what you are allowed to write: `sealedit-core` takes no platform dependencies (define a trait in core, implement it in `sealedit-platform`); `zeroize` is never reimplemented or replaced; `unsafe` stays in `sealedit-platform` and carrier platform implementations.

When a detail in `docs/DESIGN.md` conflicts with `Cargo.toml` or `FORMAT.md`, the latter wins; mention the conflict in your final response.
