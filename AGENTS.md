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
cargo llvm-cov clean --workspace
cargo coverage-verified -- esr_model:: reconciler::tests::
```

## Formal Verification Notes

Coverage uses a split gate configured in `.cargo/config.toml`:

- `cargo coverage` measures strictly **unverified code** (excluding the
  ESR-verified reconciler state machine in
  `crates/cupeler-controller/src/reconciler/` and compiling out
  `crates/cupeler-controller/src/esr_model.rs` with
  `#[cfg(all(test, not(coverage)))]` following MIP-0003 §6.1), enforcing
  `>= 85%` line coverage.
- `cargo coverage-verified -- esr_model:: reconciler::tests::` runs with
  `--no-cfg-coverage` and measures strictly
  `crates/cupeler-controller/src/reconciler/` under `esr_model` plus the
  remaining non-ESR boundary tests, enforcing `>= 85%` line coverage so no
  reconciler branch goes both unmodeled and untested. Running
  `cargo llvm-cov clean --workspace` first clears stale workspace binaries from
  `cargo coverage` so `llvm-cov` measures `reconciler/` strictly from the
  `--no-cfg-coverage` controller test binary.

Prefer adding state-machine scenarios to `esr_model.rs` rather than adding
redundant single-trace unit tests in `reconciler/tests.rs`; reserve
`reconciler/tests.rs` for non-ESR boundary, security, budget-conservation, and
I/O-count invariants. Always run
`cargo test --workspace --all-targets --all-features` to verify both unit tests
and ESR scenarios.
