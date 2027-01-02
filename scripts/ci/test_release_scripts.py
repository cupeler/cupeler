"""Unit tests for scripts/ci/release_lib.py, detect-release.py, and prepare-release.py."""

from __future__ import annotations

import importlib.util
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import release_lib  # noqa: E402

_PREP_SPEC = importlib.util.spec_from_file_location("prepare_release", SCRIPT_DIR / "prepare-release.py")
assert _PREP_SPEC is not None and _PREP_SPEC.loader is not None
prepare_release_mod = importlib.util.module_from_spec(_PREP_SPEC)
_PREP_SPEC.loader.exec_module(prepare_release_mod)


class SemverTests(unittest.TestCase):
    def test_parse_valid_and_invalid(self) -> None:
        self.assertEqual(release_lib.parse_semver("0.2.0"), (0, 2, 0, None))
        self.assertEqual(
            release_lib.parse_semver("1.0.0-alpha.1"),
            (1, 0, 0, ((1, "alpha"), (0, 1))),
        )
        for bad in ("v0.2.0", "01.2.0", "0.02.0", "0.2.0-", "0.2", "0.2.0-01", "0.2.0+meta"):
            with self.assertRaises(ValueError, msg=bad):
                release_lib.parse_semver(bad)

    def test_compare_semver_ordering(self) -> None:
        ordered = [
            "0.2.0-alpha",
            "0.2.0-alpha.1",
            "0.2.0-alpha.2",
            "0.2.0-alpha.10",
            "0.2.0-alpha.beta",
            "0.2.0-beta",
            "0.2.0-rc.1",
            "0.2.0",
            "0.2.1",
            "0.10.0",
            "1.0.0",
        ]
        for i in range(len(ordered)):
            self.assertEqual(release_lib.compare_semver(ordered[i], ordered[i]), 0)
            for j in range(i + 1, len(ordered)):
                self.assertEqual(
                    release_lib.compare_semver(ordered[i], ordered[j]),
                    -1,
                    f"{ordered[i]} < {ordered[j]}",
                )
                self.assertEqual(
                    release_lib.compare_semver(ordered[j], ordered[i]),
                    1,
                    f"{ordered[j]} > {ordered[i]}",
                )

    def test_bump_semver(self) -> None:
        self.assertEqual(release_lib.bump_semver("0.2.0", "patch"), "0.2.1")
        self.assertEqual(release_lib.bump_semver("0.2.0", "minor"), "0.3.0")
        self.assertEqual(release_lib.bump_semver("0.2.0", "major"), "1.0.0")
        self.assertEqual(release_lib.bump_semver("0.2.0", "v0.3.0-rc.1"), "0.3.0-rc.1")
        self.assertEqual(release_lib.bump_semver("0.3.0-rc.1", "0.3.0"), "0.3.0")
        with self.assertRaises(ValueError):
            release_lib.bump_semver("0.3.0-rc.1", "patch")
        with self.assertRaises(ValueError):
            release_lib.bump_semver("0.2.0", "0.2.0")
        with self.assertRaises(ValueError):
            release_lib.bump_semver("0.2.0", "0.1.9")


class TagApiTests(unittest.TestCase):
    def test_get_tag_commit_sha_peels_and_handles_errors(self) -> None:
        def fake_light(_api, _tok, _repo, path, _payload):
            self.assertEqual(path, "repos/o/r/git/ref/tags/v0.2.0")
            return 200, {"object": {"type": "commit", "sha": "aaa"}}, ""

        self.assertEqual(
            release_lib.get_tag_commit_sha("https://api", "t", "o/r", "v0.2.0", request_fn=fake_light),
            "aaa",
        )

        def fake_annotated(_api, _tok, _repo, path, _payload):
            if path.endswith("git/ref/tags/v0.2.0"):
                return 200, {"object": {"type": "tag", "sha": "tag1"}}, ""
            if path.endswith("git/tags/tag1"):
                return 200, {"object": {"type": "tag", "sha": "tag2"}}, ""
            return 200, {"object": {"type": "commit", "sha": "bbb"}}, ""

        self.assertEqual(
            release_lib.get_tag_commit_sha("https://api", "t", "o/r", "v0.2.0", request_fn=fake_annotated),
            "bbb",
        )

        self.assertIsNone(
            release_lib.get_tag_commit_sha(
                "https://api", "t", "o/r", "v0.2.0", request_fn=lambda *a: (404, None, "not found")
            )
        )
        with self.assertRaises(RuntimeError):
            release_lib.get_tag_commit_sha(
                "https://api", "t", "o/r", "v0.2.0", request_fn=lambda *a: (500, None, "boom")
            )

    def test_ensure_annotated_tag(self) -> None:
        calls: list[tuple[str, str, dict | None]] = []

        def fake_create(_api, _tok, method, path, payload):
            calls.append((method, path, payload))
            if method == "GET":
                return 404, None, "missing"
            if path.endswith("/git/tags"):
                return 201, {"sha": "tagobj"}, ""
            return 201, {"ref": "refs/tags/v0.2.0"}, ""

        self.assertEqual(
            release_lib.ensure_annotated_tag(
                "https://api", "t", "o/r", "v0.2.0", "commit1", True, request_fn=fake_create
            ),
            "created",
        )
        self.assertEqual(calls[1][2]["object"], "commit1")
        self.assertEqual(calls[2][2]["sha"], "tagobj")

        # Existing matching tag succeeds idempotently.
        self.assertEqual(
            release_lib.ensure_annotated_tag(
                "https://api",
                "t",
                "o/r",
                "v0.2.0",
                "commit1",
                False,
                request_fn=lambda *a: (200, {"object": {"type": "commit", "sha": "commit1"}}, ""),
            ),
            "existing",
        )

        # Existing mismatched tag fails closed.
        with self.assertRaises(RuntimeError):
            release_lib.ensure_annotated_tag(
                "https://api",
                "t",
                "o/r",
                "v0.2.0",
                "commit2",
                True,
                request_fn=lambda *a: (200, {"object": {"type": "commit", "sha": "commit1"}}, ""),
            )

        # Missing tag with create_tag=false fails closed.
        with self.assertRaises(RuntimeError):
            release_lib.ensure_annotated_tag(
                "https://api",
                "t",
                "o/r",
                "v0.2.0",
                "commit1",
                False,
                request_fn=lambda *a: (404, None, "missing"),
            )

        # Concurrent 422 race matching commit succeeds; mismatch fails.
        for raced_sha, should_fail in (("commit1", False), ("other", True)):
            seen_get = 0

            def fake_race(_api, _tok, method, path, _payload, raced=raced_sha):
                nonlocal seen_get
                if method == "GET":
                    seen_get += 1
                    if seen_get == 1:
                        return 404, None, "missing"
                    return 200, {"object": {"type": "commit", "sha": raced}}, ""
                if path.endswith("/git/tags"):
                    return 201, {"sha": "tagobj"}, ""
                return 422, {"message": "Reference already exists"}, "Reference already exists"

            if should_fail:
                with self.assertRaises(RuntimeError):
                    release_lib.ensure_annotated_tag(
                        "https://api", "t", "o/r", "v0.2.0", "commit1", True, request_fn=fake_race
                    )
            else:
                self.assertEqual(
                    release_lib.ensure_annotated_tag(
                        "https://api", "t", "o/r", "v0.2.0", "commit1", True, request_fn=fake_race
                    ),
                    "existing",
                )


class DetectReleaseTests(unittest.TestCase):
    def _detect(self, **kwargs):
        defaults = dict(
            event_name="push",
            ref_name="main",
            full_ref="refs/heads/main",
            sha="deadbeef",
            repository="Cupeler/Cupeler",
            head_version="0.2.0",
            before_version="0.2.0",
            tag_commit_fn=lambda _tag: None,
            crate_exists_fn=lambda _c, _v: True,
        )
        defaults.update(kwargs)
        return release_lib.detect_release(**defaults)

    def test_push_tag(self) -> None:
        res = self._detect(ref_name="v0.2.0-rc.1", full_ref="refs/tags/v0.2.0-rc.1")
        self.assertEqual(res["should_release"], "true")
        self.assertEqual(res["tag"], "v0.2.0-rc.1")
        self.assertEqual(res["version"], "0.2.0-rc.1")
        self.assertEqual(res["prerelease"], "true")
        self.assertEqual(res["create_tag"], "false")
        self.assertEqual(res["image_repo"], "cupeler/cupeler")
        self.assertEqual(res["publish_deprecated_cupeler_esr"], "false")

    def test_push_main_skips_unchanged_downgrade_or_tagged(self) -> None:
        self.assertEqual(self._detect()["should_release"], "false")
        self.assertEqual(
            self._detect(before_version="0.3.0", head_version="0.2.0")["should_release"], "false"
        )
        self.assertEqual(
            self._detect(
                before_version="0.2.0",
                head_version="0.2.1",
                tag_commit_fn=lambda _t: "already",
            )["should_release"],
            "false",
        )

    def test_push_main_version_bump_triggers_release(self) -> None:
        res = self._detect(before_version="0.2.0", head_version="0.2.1")
        self.assertEqual(res["should_release"], "true")
        self.assertEqual(res["tag"], "v0.2.1")
        self.assertEqual(res["target_ref"], "deadbeef")
        self.assertEqual(res["create_tag"], "true")
        self.assertEqual(res["publish_crates"], "true")

    def test_workflow_dispatch_blank_tag_and_create_tag(self) -> None:
        res = self._detect(
            event_name="workflow_dispatch",
            input_tag="",
            input_create_tag="true",
            input_publish_crates="true",
            input_publish_deprecated_cupeler_esr="true",
        )
        self.assertEqual(res["should_release"], "true")
        self.assertEqual(res["tag"], "v0.2.0")
        self.assertEqual(res["create_tag"], "true")
        self.assertEqual(res["publish_deprecated_cupeler_esr"], "true")

    def test_workflow_dispatch_fail_closed_guards(self) -> None:
        # Missing tag without create_tag=true
        with self.assertRaises(ValueError):
            self._detect(event_name="workflow_dispatch", input_tag="v0.2.0", input_create_tag="false")
        # Non-main branch
        with self.assertRaises(ValueError):
            self._detect(
                event_name="workflow_dispatch",
                ref_name="feature",
                full_ref="refs/heads/feature",
                input_tag="",
                input_create_tag="true",
            )
        # Version mismatch when creating tag
        with self.assertRaises(ValueError):
            self._detect(
                event_name="workflow_dispatch",
                input_tag="v0.2.1",
                input_create_tag="true",
                head_version="0.2.0",
            )
        # Refusing to move existing tag
        with self.assertRaises(ValueError):
            self._detect(
                event_name="workflow_dispatch",
                input_tag="v0.2.0",
                input_create_tag="true",
                tag_commit_fn=lambda _t: "different",
            )
        # Deprecated pointer disallowed outside 0.2.0
        with self.assertRaises(ValueError):
            self._detect(
                event_name="workflow_dispatch",
                input_tag="v0.2.1",
                input_create_tag="true",
                head_version="0.2.1",
                input_publish_deprecated_cupeler_esr="true",
            )
        # Deprecated pointer with publish_crates=false requires cupeler 0.2.0 live
        with self.assertRaises(ValueError):
            self._detect(
                event_name="workflow_dispatch",
                input_tag="v0.2.0",
                input_create_tag="true",
                input_publish_crates="false",
                input_publish_deprecated_cupeler_esr="true",
                crate_exists_fn=lambda _c, _v: False,
            )


class PrepareReleaseTests(unittest.TestCase):
    def _copy_fixture(self, tmp: pathlib.Path) -> pathlib.Path:
        root = tmp / "repo"
        root.mkdir()
        for rel in (
            "Cargo.toml",
            "LICENSE",
            "CHANGELOG.md",
            "Dockerfile",
            "README.md",
            "deploy/deployment.yaml",
            "scripts/ci/extract-changelog.sh",
            *(f"crates/{c}/LICENSE" for c in release_lib.PUBLISHED_CRATES),
            *(f"crates/{c}/README.md" for c in release_lib.PUBLISHED_CRATES),
        ):
            src = REPO_ROOT / rel
            dst = root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
        return root

    def _init_git(self, root: pathlib.Path) -> None:
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=root, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
        subprocess.run(["git", "add", "."], cwd=root, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "initial commit"], cwd=root, check=True)
        subprocess.run(["git", "tag", "v0.2.0"], cwd=root, check=True)
        (root / "dummy.txt").write_text("change\n", encoding="utf-8")
        subprocess.run(["git", "add", "dummy.txt"], cwd=root, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "feat: sample change"], cwd=root, check=True)

    def test_prepare_patch_with_populated_unreleased_and_minor_draft(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = self._copy_fixture(pathlib.Path(tmpdir))
            self._init_git(root)
            changelog_path = root / "CHANGELOG.md"
            text = changelog_path.read_text(encoding="utf-8")
            if "## [Unreleased]" not in text:
                changelog_path.write_text(
                    text.replace("## [0.2.0]", "## [Unreleased]\n\n### Added\n\n- Something new.\n\n## [0.2.0]", 1),
                    encoding="utf-8",
                )
            res = prepare_release_mod.prepare_release(root, "patch", "2027-01-02")
            self.assertEqual(res["version"], "0.2.1")
            self.assertIn("ghcr.io/cupeler/cupeler:v0.2.1", (root / "deploy/deployment.yaml").read_text())
            # Historical 0.2.0 rename note preserved in crates/cupeler/README.md.
            cupeler_readme = (root / "crates/cupeler/README.md").read_text(encoding="utf-8")
            self.assertIn("Renamed from `cupeler-esr` at `0.2.0`", cupeler_readme)
            self.assertIn("Pre-1.0 SemVer (`0.2.1`)", cupeler_readme)

            # Second bump (minor) with empty [Unreleased] drafts from git log.
            res2 = prepare_release_mod.prepare_release(root, "minor", "2027-01-03")
            self.assertEqual(res2["version"], "0.3.0")
            self.assertIn("patch bumps (`0.3.x`)", (root / "crates/cupeler/README.md").read_text())
            self.assertIn("feat: sample change", (root / "CHANGELOG.md").read_text())

    def test_prepare_prerelease_leaves_deploy_tag_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = self._copy_fixture(pathlib.Path(tmpdir))
            self._init_git(root)
            before_deploy = (root / "deploy/deployment.yaml").read_text(encoding="utf-8")
            res = prepare_release_mod.prepare_release(root, "0.3.0-rc.1", "2027-01-04")
            self.assertEqual(res["prerelease"], "true")
            self.assertEqual((root / "deploy/deployment.yaml").read_text(encoding="utf-8"), before_deploy)
            with self.assertRaises(ValueError):
                prepare_release_mod.prepare_release(root, "0.3.0-rc.1", "2027-01-05")

    def test_prepare_major_1_0_0_and_post_1_0_bumps(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = self._copy_fixture(pathlib.Path(tmpdir))
            self._init_git(root)

            res1 = prepare_release_mod.prepare_release(root, "major", "2027-01-05")
            self.assertEqual(res1["version"], "1.0.0")
            for crate in release_lib.PUBLISHED_CRATES:
                readme = (root / "crates" / crate / "README.md").read_text(encoding="utf-8")
                self.assertIn("SemVer (`1.0.0`)", readme)
                self.assertIn("bumps (`1.x.y`)", readme)
                self.assertNotIn("Pre-1.0 SemVer", readme)

            res2 = prepare_release_mod.prepare_release(root, "minor", "2027-01-06")
            self.assertEqual(res2["version"], "1.1.0")
            self.assertIn(
                "SemVer (`1.1.0`)", (root / "crates/cupeler/README.md").read_text(encoding="utf-8")
            )

            res3 = prepare_release_mod.prepare_release(root, "major", "2027-01-07")
            self.assertEqual(res3["version"], "2.0.0")
            self.assertIn(
                "bumps (`2.x.y`)", (root / "crates/cupeler/README.md").read_text(encoding="utf-8")
            )

    def test_require_current_tagged_rejects_untagged_without_mutating(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = self._copy_fixture(pathlib.Path(tmpdir))
            self._init_git(root)
            subprocess.run(["git", "tag", "-d", "v0.2.0"], cwd=root, check=True)
            cargo_before = (root / "Cargo.toml").read_text(encoding="utf-8")
            changelog_before = (root / "CHANGELOG.md").read_text(encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "has no tag 'v0.2.0' yet"):
                prepare_release_mod.prepare_release(
                    root, "patch", "2027-01-05", require_current_tagged=True
                )
            self.assertEqual((root / "Cargo.toml").read_text(encoding="utf-8"), cargo_before)
            self.assertEqual((root / "CHANGELOG.md").read_text(encoding="utf-8"), changelog_before)

            subprocess.run(["git", "tag", "v0.2.0"], cwd=root, check=True)
            subprocess.run(["git", "tag", "v0.2.1"], cwd=root, check=True)
            with self.assertRaisesRegex(ValueError, "target tag 'v0.2.1' already exists"):
                prepare_release_mod.prepare_release(
                    root, "patch", "2027-01-05", require_current_tagged=True
                )
            self.assertEqual((root / "Cargo.toml").read_text(encoding="utf-8"), cargo_before)

    def test_prepare_stable_after_prerelease_drafts_from_last_stable_tag(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = self._copy_fixture(pathlib.Path(tmpdir))
            self._init_git(root)
            # Clear [Unreleased] so both releases draft from git history.
            changelog_path = root / "CHANGELOG.md"
            text = changelog_path.read_text(encoding="utf-8")
            text = text[text.index("## [0.2.0]") :]
            changelog_path.write_text("# Changelog\n\n## [Unreleased]\n\n" + text, encoding="utf-8")
            subprocess.run(["git", "add", "CHANGELOG.md"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "chore: clear unreleased"], cwd=root, check=True)

            prepare_release_mod.prepare_release(root, "0.3.0-rc.1", "2027-01-04")
            subprocess.run(["git", "add", "-u"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "chore(release): prepare v0.3.0-rc.1"], cwd=root, check=True)
            subprocess.run(["git", "tag", "v0.3.0-rc.1"], cwd=root, check=True)

            res = prepare_release_mod.prepare_release(root, "0.3.0", "2027-01-05")
            self.assertEqual(res["version"], "0.3.0")
            updated = changelog_path.read_text(encoding="utf-8")
            sec_start = updated.index("## [0.3.0]")
            sec_end = updated.index("## [0.3.0-rc.1]")
            section = updated[sec_start:sec_end]
            self.assertIn("feat: sample change", section)

    def test_release_branch_rerun_preserves_manual_edits(self) -> None:
        # Pure helper behavior.
        self.assertEqual(
            release_lib.check_existing_release_branch("chore/release-v0.2.1", "", False),
            "create",
        )
        self.assertEqual(
            release_lib.check_existing_release_branch("chore/release-v0.2.1", "abc123", True),
            "overwrite",
        )
        with self.assertRaisesRegex(ValueError, "overwrite_existing_branch=true"):
            release_lib.check_existing_release_branch(
                "chore/release-v0.2.1",
                "abc123def456",
                False,
                "https://github.com/cupeler/cupeler/pull/99",
            )

        # Bare-remote check verifying manual commit survives overwrite=False.
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = pathlib.Path(tmpdir)
            bare = tmp / "origin.git"
            subprocess.run(["git", "init", "--bare", "-q", str(bare)], check=True)
            work = self._copy_fixture(tmp)
            self._init_git(work)
            subprocess.run(["git", "remote", "add", "origin", str(bare)], cwd=work, check=True)
            subprocess.run(["git", "checkout", "-q", "-b", "chore/release-v0.2.1"], cwd=work, check=True)
            (work / "CHANGELOG.md").write_text(
                (work / "CHANGELOG.md").read_text(encoding="utf-8") + "\n<!-- manual edit -->\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "-u"], cwd=work, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "docs: manual changelog edit"], cwd=work, check=True)
            subprocess.run(["git", "push", "-q", "origin", "chore/release-v0.2.1"], cwd=work, check=True)
            manual_sha = subprocess.check_output(
                ["git", "rev-parse", "refs/heads/chore/release-v0.2.1"], cwd=bare, text=True
            ).strip()

            remote_sha = subprocess.check_output(
                ["git", "ls-remote", "--heads", "origin", "refs/heads/chore/release-v0.2.1"],
                cwd=work,
                text=True,
            ).split()[0]
            with self.assertRaises(ValueError):
                release_lib.check_existing_release_branch(
                    "chore/release-v0.2.1", remote_sha, False
                )
            still_sha = subprocess.check_output(
                ["git", "rev-parse", "refs/heads/chore/release-v0.2.1"], cwd=bare, text=True
            ).strip()
            self.assertEqual(still_sha, manual_sha)

            # With overwrite=True, --force-with-lease updates cleanly.
            self.assertEqual(
                release_lib.check_existing_release_branch(
                    "chore/release-v0.2.1", remote_sha, True
                ),
                "overwrite",
            )
            subprocess.run(["git", "checkout", "-q", "--detach", "HEAD~1"], cwd=work, check=True)
            subprocess.run(
                [
                    "git",
                    "push",
                    "-q",
                    f"--force-with-lease=refs/heads/chore/release-v0.2.1:{remote_sha}",
                    "origin",
                    "HEAD:refs/heads/chore/release-v0.2.1",
                ],
                cwd=work,
                check=True,
            )
            new_sha = subprocess.check_output(
                ["git", "rev-parse", "refs/heads/chore/release-v0.2.1"], cwd=bare, text=True
            ).strip()
            self.assertNotEqual(new_sha, manual_sha)


if __name__ == "__main__":
    unittest.main()
