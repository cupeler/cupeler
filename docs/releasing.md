# Releasing `cupeler`

Releases are designed to work entirely from the **GitHub Mobile app or PWA** —
no local git client or laptop is required.

## Standard Release Flow (Future Releases: `v0.2.1`, `v0.3.0`, ...)

1. **Open the Release PR** (from your phone):
   - Go to **Actions → Prepare Release PR → Run workflow** on `main`.
   - Set `bump` to `patch`, `minor`, `major`, or an explicit SemVer version
     (for example `0.2.1` or `0.3.0-rc.1`).
   - The workflow runs [`scripts/ci/prepare-release.py`](../scripts/ci/prepare-release.py)
     and `cargo update --workspace --offline`, pushes branch
     `chore/release-vX.Y.Z`, and opens (or updates) the Release PR.
   - *(Branch names use `chore/release-v*` rather than `release-*` because the
     `release-branches` ruleset protects `refs/heads/release-*`.)*
   - If you prefer, you can also ask an agent or edit a branch manually; any PR
     that bumps `[workspace.package].version` works the same way.
2. **Review & adjust release notes (optional):**
   - Review the diff and edit `CHANGELOG.md` directly in the GitHub web/mobile
     UI if you want to curate the notes before merging.
   - Wait for **`CI passed`** to go green. On version-bump PRs, `ci.yml`
     automatically validates lockstep versions, `deploy/deployment.yaml`,
     `LICENSE` copies, `CHANGELOG.md`, and runs a 4-crate
     `cargo publish --dry-run --locked`.
3. **Merge the Release PR:**
   - Tap **Merge** in GitHub Mobile / PWA.
   - Merging to `main` triggers [`.github/workflows/release.yml`](../.github/workflows/release.yml),
     which detects the strictly newer `Cargo.toml` version whose `vX.Y.Z` tag
     does not exist yet, then:
     1. Verifies ancestry, metadata, tests, doctests, docs, feature isolation,
        and 4-crate `cargo publish --dry-run --locked`.
     2. Builds `linux/amd64` + `linux/arm64` release binaries and multi-arch
        `ghcr.io/cupeler/cupeler:vX.Y.Z` (`+ latest` for the highest stable
        version).
     3. Publishes `cupeler`, `cupeler-k8s-model`, `cupeler-kube-runtime`, and
        `cupeler-kine-harness` in topological order via **crates.io Trusted
        Publishing (OIDC)** (blank environment).
     4. Creates the annotated git tag `vX.Y.Z` on the merged `main` commit.
     5. Publishes the GitHub Release with binaries, manifests, CRD, and
        `SHA256SUMS.txt`.

Normal non-version-bump merges to `main` exit cleanly in the fast read-only
`detect` job (`should_release=false`).

## Cutting an Already-Bumped Release (One-Time `v0.2.0` + `cupeler-esr 0.2.0`)

Because `main` is already bumped to `0.2.0`, you can cut `v0.2.0` directly from
your phone without creating another PR:

1. **Before running (one-time checks):**
   - Confirm the `CARGO_REGISTRY_TOKEN` GitHub Actions secret is **deleted** so
     `release.yml` uses pure OIDC.
   - Confirm **Trusted Publishing** (`cupeler/cupeler`, `release.yml`, blank
     environment) is configured on all four active crates:
     `cupeler`, `cupeler-k8s-model`, `cupeler-kube-runtime`,
     `cupeler-kine-harness`.
   - If you also want `release.yml` to publish the one-time terminal
     `cupeler-esr 0.2.0` deprecation pointer via OIDC, temporarily configure the
     same Trusted Publisher (`cupeler/cupeler`, `release.yml`, blank
     environment) on `cupeler-esr` first.
2. **Run from GitHub Mobile / PWA:**
   - Go to **Actions → Release → Run workflow** on branch **`main`**.
   - Leave `tag` **blank** (defaults to `v0.2.0` from `Cargo.toml`).
   - Check **`create_tag: true`**.
   - Keep **`publish_crates: true`**.
   - Check **`publish_deprecated_cupeler_esr: true`** (fenced strictly to
     `workflow_dispatch` and version `0.2.0`; runs credential-free dry-run,
     deprecation-warning check, and `cupeler-k8s-model = "=0.1.0"` resolution
     check before OIDC upload).
3. **After it succeeds:**
   - **Remove** the `release.yml` Trusted Publisher entry from **`cupeler-esr`**
     settings on crates.io so the retired crate cannot be published again.
   - **Do NOT yank `cupeler-esr 0.1.0`** (published `0.1.0` companion crates
     depend on `^0.1.0`).

If you skipped `publish_deprecated_cupeler_esr` during the first `v0.2.0` run,
you can re-run **Actions → Release → Run workflow** on `main` with `tag: v0.2.0`,
`create_tag: false`, `publish_crates: false`, and
`publish_deprecated_cupeler_esr: true` once `cupeler 0.2.0` is live.

## Optional One-Time GitHub Settings

- **Auto-open Release PRs:** Under **Settings → Actions → General → Workflow
  permissions**, enable **Allow GitHub Actions to create and approve pull
  requests** so `Prepare Release PR` can open PRs with `GITHUB_TOKEN`. If left
  disabled, the workflow still pushes `chore/release-vX.Y.Z` and prints a 1-tap
  compare link in the job summary.
- **Auto-run CI on bot-opened PRs:** PRs created with `GITHUB_TOKEN` do not
  automatically trigger `pull_request` workflows. Either close and reopen the
  PR once (or commit a `CHANGELOG.md` tweak) from mobile, or store a
  fine-grained `RELEASE_PR_TOKEN` secret (`contents: write`,
  `pull_requests: write`) so `Prepare Release PR` triggers CI immediately.

## Manual Tag Push & Recovery

- Pushing an annotated `vX.Y.Z` or `vX.Y.Z-prerelease` tag directly still
  triggers `release.yml` as before.
- For partial failures, prefer **Re-run failed jobs** on the original Actions
  run so the original binaries and container digests are reused. Re-running an
  already-published tag skips existing crates, preserves pinned GHCR digests
  and GitHub Release assets, and refuses to move an existing tag to a different
  commit.
