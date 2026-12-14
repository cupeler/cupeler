# AGENTS.md

## Pull request branches

Name pull request branches `<agent-name>/<name-describing-the-task>`, in
lowercase kebab-case, for example `antigravity/bootstrap-cupeler-workspace`,
`claude/add-coverage-gate`, or `codex/fix-kine-seeder`.

- `<agent-name>` names the coding agent, not the model: use `antigravity`,
  `claude` for Claude models, `codex` for Codex, `copilot` for GitHub Copilot.
- `<name-describing-the-task>` is a short summary of the change.

## Verification commands

Run all workspace checks locally before opening or updating a pull request:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
cargo test --workspace --doc --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo coverage
```

## Formal Verification Notes

Exhaustive ESR schedule exploration in `crates/cupeler-controller/src/esr_model.rs`
is gated with `#[cfg(all(test, not(coverage)))]` so `cargo coverage` measures
direct unit-test coverage without instrumenting state-space searches (following
MIP-0003 §6.1). Always run `cargo test --workspace --all-targets --all-features`
to verify both unit tests and ESR scenarios.
