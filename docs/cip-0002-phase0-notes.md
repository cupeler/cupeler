# CIP-0002 Phase 0 Notes: Workspace & Workflow Rename (`cupeler-esr` → `cupeler`)

- **Branch:** `antigravity/cip-0002-phase0-rename-cupeler`
- **Base:** `main` at `bb97acf`
- **Workspace version:** `0.1.0` (unchanged in Phase 0; lockstep `0.2.0` bump happens in Phase 4)

## Pre-Rename crates.io Availability Check

Checked with an explicit `User-Agent` header (crates.io rejects bare `curl` requests without `User-Agent` with HTTP `403`):

- `https://crates.io/api/v1/crates/cupeler` → HTTP `404` (`{"errors":[{"detail":"crate \`cupeler\` does not exist"}]}`)
- `https://crates.io/api/v1/crates/cupeler-esr` → HTTP `200`

## Exact Changes

### Directory Moves
- `git mv crates/cupeler crates/cupeler-cli`
- `git mv crates/cupeler-esr crates/cupeler`

### `crates/cupeler-cli/` (internal CLI & controller binary package)
- `Cargo.toml`: renamed package to `cupeler-cli` (`publish = false`) and added explicit `[[bin]]` with `name = "cupeler"`, `path = "src/main.rs"`, `doc = false` to eliminate the `target/doc/cupeler/index.html` rustdoc output filename collision.
- `src/main.rs`: updated imports to `cupeler_cli::cli::{CliError, Command, execute, parse_args}` and `cupeler_cli::cli::RunArgs`.
- `tests/live_e2e.rs`: updated import to `cupeler_cli::cli::run_cli`.
- `tests/readme_widget_example.rs`: updated assertion path to `crates/cupeler-cli/tests/fixtures/readme_widget_operator.rs`.
- `src/lib.rs`: kept `#![doc = include_str!("../../../README.md")]` unchanged.

### `crates/cupeler/` (published zero-dependency `std`-only verification library)
- `Cargo.toml`: renamed package to `cupeler` (no `[[bin]]`), updated `description` to identify it as the zero-dependency `std`-only verification library scoped to `0.1.0` ESR + finite state machines.
- `src/lib.rs`: updated module doc `cupeler-esr` → `cupeler`.
- `README.md`: updated title to `# \`cupeler\``, updated first sentence to identify `cupeler` on crates.io as the core `std`-only verification library with links to GitHub Releases (`https://github.com/cupeler/cupeler/releases`) and GHCR (`ghcr.io/cupeler/cupeler`), added a prominent `0.1.0` compatibility note advising users of published `0.1.0` companion crates to stay on `cupeler-esr = "0.1.0"` until `0.2.0` to avoid `E0308` type mismatches, and updated the `job_lease` snippet import to `use cupeler::`.
- `examples/job_lease.rs` and `tests/esr_mutations.rs`: updated imports to `use cupeler::` and updated doc/assertion strings (`crates/cupeler/README.md`).

### Root & Companion Crates
- `Cargo.toml`: replaced `cupeler-esr = { version = "0.1.0", path = "crates/cupeler-esr" }` with `cupeler = { version = "0.1.0", path = "crates/cupeler" }`; kept `version = "0.1.0"`.
- `Cargo.lock`: regenerated via `cargo check --workspace --all-targets --all-features`.
- `crates/cupeler-core/Cargo.toml`: removed unused direct `cupeler-esr.workspace = true`.
- `crates/cupeler-{k8s-model,kube-runtime,kine-harness,controller}/Cargo.toml` and `.rs` imports/docs: replaced `cupeler-esr` / `cupeler_esr` with `cupeler`. (`cargo fmt --all` sorted `use cupeler::` before `use cupeler_core::` in `crates/cupeler-controller/src/esr_model.rs`.)
- `crates/cupeler-{k8s-model,kube-runtime,kine-harness}/README.md`: replaced `cupeler-esr` / `cupeler_esr` with `cupeler`; updated the production tree list in `crates/cupeler-k8s-model/README.md` (`cupeler` → `cupeler-cli`).
- `README.md`: updated Workspace Crates table (`cupeler` → `crates/cupeler/README.md`, `cupeler-cli` row). Intentionally kept `cupeler-esr = "0.1.0"` and `cupeler_esr::EsrModel` in the published `0.1.0` operator example/prose until Phase 4.

### Workflows & Scripts
- `.github/workflows/ci.yml`:
  - `Run examples` and `Verify README examples`: `-p cupeler --example job_lease`, `-p cupeler --test esr_mutations ...`, `-p cupeler-cli --test readme_widget_example`.
  - `Check dev-only feature isolation`: replaced `cupeler` with `cupeler-cli` in the loop and asserted `cargo tree -p cupeler -e normal --locked` has only the single `cupeler v...` line.
  - `Check external consumer smoke build`: derived `$version` dynamically from `[workspace.package]` via `python3`/`tomllib`; updated `cargo package` lists and standalone verify call to `-p cupeler`; replaced `cupeler-*-0.1.0.crate` glob with explicit `for crate in cupeler cupeler-k8s-model cupeler-kube-runtime cupeler-kine-harness` loop unpacking `${crate}-${version}.crate`; updated `consumer/Cargo.toml`, `consumer/tests/smoke.rs` (`use cupeler::...`), and `pkg-test/Cargo.toml` (`<<EOF` expanding `$version` and patching `cupeler`).
  - `Build docs` (`rust` and `docs` jobs): captured stderr via `tee` to fail on any `output filename collision` warning and checked `target/doc/cupeler/model/trait.EsrModel.html` and `target/doc/cupeler_cli/index.html`. (Note: `EsrModel` is defined in `pub mod model` and re-exported at the root, so rustdoc emits `target/doc/cupeler/model/trait.EsrModel.html` rather than `target/doc/cupeler/trait.EsrModel.html`.)
  - `docs` job comment: updated to `crates/cupeler-cli/src/lib.rs`.
- `scripts/ci/docs-only.sh`: updated comment to `crates/cupeler-cli/src/lib.rs`.
- `.github/workflows/release.yml`: updated `LICENSE` loop, 9-crate `cargo metadata` assertion (5 unpublished: `cupeler-cli`, `cupeler-controller`, `cupeler-core`, `cupeler-sandbox`, `cupeler-types`; 4 published: `cupeler`, `cupeler-k8s-model`, `cupeler-kube-runtime`, `cupeler-kine-harness`), crates.io existence check, dev-only feature isolation loop (`cupeler-cli` + zero-external-dep assertion on `cupeler`), `cargo publish --dry-run`, topological publish order (`cupeler` → `cupeler-k8s-model` → `cupeler-kube-runtime` → `cupeler-kine-harness`), and release notes crate list.

### Deliberately Unchanged in Phase 0
- `crates/cupeler-kube-runtime/src/logging.rs:570` (`cupeler::cli` arbitrary log-filter test target prefix).
- `docs/cip-0001-*.md`, `docs/cip-0002-trace-replay.md`, `docs/cupeler-phase*.md`, `CHANGELOG.md`, `docs/minkgw-adoption-guide.md`, `Dockerfile`, and `deploy/`.
- `crates/cupeler/README.md` lines 14–17 (intentional `cupeler-esr = "0.1.0"` compatibility warning for `0.1.0` companion crate users).

## Verification Results

- `cargo fmt --all -- --check`: PASS
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: PASS
- `cargo test --workspace --all-targets --all-features --locked`: PASS (all unit/integration/example tests passed; `readme_job_lease_example_stays_in_sync` and `root_readme_widget_example_stays_in_sync` both passed; `cupeler-cli` `live_e2e` passed)
- `cargo test --workspace --doc --all-features --locked`: PASS (1 ignored doctest in `cupeler_cli` matching root `README.md` `rust,ignore` block)
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked`: PASS (zero `output filename collision` warnings; `target/doc/cupeler/model/trait.EsrModel.html` and `target/doc/cupeler_cli/index.html` both verified present)
- `cargo coverage --locked`: PASS — **92.14%** lines (37,078 total, 2,916 missed), 92.03% regions, 89.19% functions (gate: `>= 85%`)
- `cargo llvm-cov clean --workspace && cargo coverage-verified --locked -- esr_model:: reconciler::tests::`: PASS — **92.05%** lines (3,119 total, 248 missed), 90.23% regions, 98.22% functions (gate: `>= 85%`; 75 passed, 61 filtered out)
- `cargo build --release --locked --bin cupeler && ./target/release/cupeler version`: PASS (`cupeler 0.1.0`)
- `cargo tree -p cupeler -e normal --locked`: PASS (single line: `cupeler v0.1.0`)
- `cargo metadata` 9-crate publish assertion, dev-only feature isolation loop (`cupeler-cli` + workspace crates), and `cupeler-k8s-model --no-default-features` isolation: PASS
- `sh -n scripts/ci/docs-only.sh`: PASS
- `rg -n "cupeler-esr|cupeler_esr" Cargo.toml crates/ .github/ scripts/`: only the 3 deliberate compatibility-note lines in `crates/cupeler/README.md` (zero matches in code, manifests, workflows, or scripts)
- External consumer smoke build (all 4 `.crate` tarballs + `consumer` + `pkg-test` offline) and `cargo publish --dry-run --locked -p cupeler`: run on the committed tree (results recorded in the PR description).
