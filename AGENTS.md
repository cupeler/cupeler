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
  remaining non-ESR boundary tests, enforcing `>= 85%` line coverage so
  reconciler branches are executed by ESR exploration or boundary tests. Note
  that line coverage tracks *execution*, not assertion strength: a branch hit
  during exploration can still harbor a bug if the ESR oracle normalizes away
  the affected field or never constructs that state. Running
  `cargo llvm-cov clean --workspace` first clears stale workspace binaries from
  `cargo coverage` so `llvm-cov` measures `reconciler/` strictly from the
  `--no-cfg-coverage` controller test binary.

Prefer adding state-machine scenarios to `esr_model.rs` rather than adding
redundant single-trace unit tests in `reconciler/tests.rs`; however, retain
direct boundary unit tests in `reconciler/tests.rs` for:

- **Status fields normalized away by `canonical_cupel_json` in `esr_model.rs`:**
  `assayRunCounter`, `nextAssayAtSecs`, `lastRemediationAtSecs`,
  `lastRemediationAssayId` run-seq suffix, `observedManagersTargetGeneration`,
  `activeAssay.runSeq`, `activeAssay.targetGeneration`,
  `activeAssay.sandboxNamespace` run-seq suffix, and `lastAssay.assayId`
  run-seq suffix.
- **Unmodeled behaviors / boundaries:** progressed-not-available deployments,
  surge rollouts (`surge_replicas > 0`), kubelet quiescence filtering,
  write-boundary swaps, late pod drain completing after an abort receipt,
  watch recovery after `TargetUnavailable`, stale status stripping and
  resuming a partly executed scrub plan (the clean-start oracle starts from
  current objects and inherits a missed strip), spec edits that stay in
  `Remediate` mode mid-drain (generation-change fence cancellation),
  `ShadowTimedOut` verdict mapping, and invalid/unsupported `targetRef`
  finalizer cleanup.
- **Non-ESR invariants:** security, RBAC (including pre-fence target-SA
  `delete` and status-`patch` permission checks), budget-conservation, and
  I/O-count invariants.

Property tests (`proptest`) vary the data that ESR scenarios fix. Use them for
pure functions over cluster state, and `cupeler::walk` for schedules too long to
explore exhaustively. They supplement ESR scenarios and never replace them.

- Gate suites with `#![cfg(not(coverage))]` so that random inputs never count
  towards the unverified-code gate.
- Pin each bug they find with a plain unit test, and commit the
  `*.proptest-regressions` file.
- Search longer with `PROPTEST_CASES=100000`. CI sets `PROPTEST_RNG_SEED`: fixed
  for pull requests, and the run ID otherwise.

Always run `cargo test --workspace --all-targets --all-features` to verify unit
tests, property tests, and ESR scenarios.
