#!/usr/bin/env python3
"""Prepare a lockstep version bump and CHANGELOG entry for a Release PR."""

from __future__ import annotations

import argparse
import datetime
import pathlib
import re
import subprocess
import sys

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from release_lib import (  # noqa: E402
    PUBLISHED_CRATES,
    bump_semver,
    is_prerelease,
    parse_semver,
    read_workspace_version,
    verify_release_files,
)

COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
UNRELEASED_RE = re.compile(r"^## \[Unreleased\][^\n]*\n", re.MULTILINE)
ANY_VERSION_HEADING_RE = re.compile(r"^## \[", re.MULTILINE)


def _replace_exact(text: str, pattern: str, replacement: str, expected: int, label: str) -> str:
    updated, count = re.subn(pattern, replacement, text, flags=re.MULTILINE)
    if count != expected:
        raise ValueError(f"{label}: expected {expected} replacement(s), matched {count}")
    return updated


def _update_cargo_toml(repo_root: pathlib.Path, current: str, target: str) -> None:
    path = repo_root / "Cargo.toml"
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines(keepends=True)
    section = ""
    ws_pkg_count = 0
    internal_dep_count = 0
    ver_pat = re.compile(rf'(version\s*=\s*"){re.escape(current)}(")')
    new_lines: list[str] = []

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped
            new_lines.append(line)
            continue
        if section == "[workspace.package]" and re.match(r'^version\s*=', stripped):
            updated, count = ver_pat.subn(rf"\g<1>{target}\g<2>", line, count=1)
            if count != 1:
                raise ValueError(
                    f"Cargo.toml [workspace.package].version did not match expected '{current}'"
                )
            ws_pkg_count += 1
            new_lines.append(updated)
            continue
        if section == "[workspace.dependencies]" and re.search(r'path\s*=\s*"crates/', line):
            updated, count = ver_pat.subn(rf"\g<1>{target}\g<2>", line, count=1)
            if count != 1:
                raise ValueError(
                    f"Cargo.toml internal dependency line did not match expected '{current}': {stripped}"
                )
            internal_dep_count += 1
            new_lines.append(updated)
            continue
        new_lines.append(line)

    if ws_pkg_count != 1:
        raise ValueError(
            f"Cargo.toml [workspace.package].version: expected 1 match, found {ws_pkg_count}"
        )
    if internal_dep_count != 8:
        raise ValueError(
            f"Cargo.toml internal [workspace.dependencies]: expected 8 matches, found {internal_dep_count}"
        )
    path.write_text("".join(new_lines), encoding="utf-8")


def _update_release_docs(repo_root: pathlib.Path, target: str) -> None:
    major, minor, _, _ = parse_semver(target)

    deploy_path = repo_root / "deploy" / "deployment.yaml"
    deploy_text = deploy_path.read_text(encoding="utf-8")
    deploy_text = _replace_exact(
        deploy_text,
        r"^(\s*image:\s*)ghcr\.io/cupeler/cupeler:[^\s]+$",
        rf"\g<1>ghcr.io/cupeler/cupeler:v{target}",
        1,
        "deploy/deployment.yaml image",
    )
    deploy_path.write_text(deploy_text, encoding="utf-8")

    dockerfile_path = repo_root / "Dockerfile"
    dockerfile_text = dockerfile_path.read_text(encoding="utf-8")
    dockerfile_text = _replace_exact(
        dockerfile_text,
        r"(-t\s+ghcr\.io/cupeler/cupeler:)v[^\s]+",
        rf"\g<1>v{target}",
        1,
        "Dockerfile header tag",
    )
    dockerfile_path.write_text(dockerfile_text, encoding="utf-8")

    readme_path = repo_root / "README.md"
    readme_text = readme_path.read_text(encoding="utf-8")
    readme_text = _replace_exact(
        readme_text,
        r'^(cupeler(?:-(?:k8s-model|kube-runtime|kine-harness))?\s*=\s*(?:\{\s*version\s*=\s*)?")[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(")',
        rf"\g<1>{target}\g<2>",
        5,
        "README.md dependency snippet",
    )
    readme_text = _replace_exact(
        readme_text,
        r"(-t\s+ghcr\.io/cupeler/cupeler:)v[^\s]+",
        rf"\g<1>v{target}",
        1,
        "README.md Docker image tag",
    )
    readme_path.write_text(readme_text, encoding="utf-8")

    semver_line_pat = (
        r"(?:- Pre-1\.0 SemVer \(`[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?`\): "
        r"minor bumps \(`0\.x\.0`\) may introduce breaking API\n"
        r"  changes; patch bumps \(`0\.[0-9]+\.x`\) are backwards-compatible\.|"
        r"- SemVer \(`[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?`\): "
        r"breaking API changes require a major bump; minor and patch\n"
        r"  bumps \(`[0-9]+\.x\.y`\) are backwards-compatible\.)"
    )
    if major == 0:
        semver_line_repl = (
            f"- Pre-1.0 SemVer (`{target}`): minor bumps (`0.x.0`) may introduce breaking API\n"
            f"  changes; patch bumps (`0.{minor}.x`) are backwards-compatible."
        )
    else:
        semver_line_repl = (
            f"- SemVer (`{target}`): breaking API changes require a major bump; minor and patch\n"
            f"  bumps (`{major}.x.y`) are backwards-compatible."
        )
    for crate in PUBLISHED_CRATES:
        crate_readme = repo_root / "crates" / crate / "README.md"
        text = crate_readme.read_text(encoding="utf-8")
        text = _replace_exact(
            text,
            rf"^{semver_line_pat}$",
            semver_line_repl,
            1,
            f"crates/{crate}/README.md SemVer line",
        )
        crate_readme.write_text(text, encoding="utf-8")


STABLE_TAG_RE = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")


def _tag_exists(repo_root: pathlib.Path, tag: str) -> bool:
    proc = subprocess.run(
        ["git", "rev-parse", "-q", "--verify", f"refs/tags/{tag}"],
        cwd=repo_root,
        check=False,
        capture_output=True,
    )
    return proc.returncode == 0


def _draft_notes_from_git(repo_root: pathlib.Path, target: str) -> str:
    tag_proc = subprocess.run(
        ["git", "tag", "--list", "v*", "--sort=-v:refname"],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )
    target_is_pre = is_prerelease(target)
    last_tag = ""
    if tag_proc.returncode == 0:
        for line in tag_proc.stdout.splitlines():
            candidate = line.strip()
            if not candidate:
                continue
            if not target_is_pre and not STABLE_TAG_RE.fullmatch(candidate):
                continue
            last_tag = candidate
            break

    cmd = ["git", "log", "--no-merges", "--pretty=format:- %s"]
    if last_tag:
        cmd.append(f"{last_tag}..HEAD")
    else:
        cmd.extend(["-n", "20"])
    log_proc = subprocess.run(cmd, cwd=repo_root, check=False, capture_output=True, text=True)
    lines = [
        line.strip()
        for line in (log_proc.stdout.splitlines() if log_proc.returncode == 0 else [])
        if line.strip()
    ]
    if not lines:
        return f"### Changed\n\n- Release v{target}.\n"
    return "### Changed\n\n" + "\n".join(lines) + "\n"


def _update_changelog(repo_root: pathlib.Path, target: str, release_date: str) -> None:
    path = repo_root / "CHANGELOG.md"
    text = path.read_text(encoding="utf-8")

    existing_pat = re.compile(rf"^## \[{re.escape(target)}\](?:\s|$)", re.MULTILINE)
    if existing_pat.search(text):
        raise ValueError(f"CHANGELOG.md already contains a section for [{target}]")

    unreleased_match = UNRELEASED_RE.search(text)
    if unreleased_match:
        body_start = unreleased_match.end()
        next_match = ANY_VERSION_HEADING_RE.search(text, pos=body_start)
        body_end = next_match.start() if next_match else len(text)
        body = text[body_start:body_end]
        meaningful = COMMENT_RE.sub("", body).strip()
        if meaningful:
            replacement = f"## [Unreleased]\n\n## [{target}] - {release_date}\n"
            updated = text[: unreleased_match.start()] + replacement + text[unreleased_match.end() :]
        else:
            draft = _draft_notes_from_git(repo_root, target)
            replacement = f"## [Unreleased]\n\n## [{target}] - {release_date}\n\n{draft}\n"
            updated = text[: unreleased_match.start()] + replacement + text[body_end:]
    else:
        first_heading = ANY_VERSION_HEADING_RE.search(text)
        if not first_heading:
            raise ValueError("CHANGELOG.md has no `## [` version heading")
        draft = _draft_notes_from_git(repo_root, target)
        insertion = f"## [Unreleased]\n\n## [{target}] - {release_date}\n\n{draft}\n"
        updated = text[: first_heading.start()] + insertion + text[first_heading.start() :]

    path.write_text(updated, encoding="utf-8")


def prepare_release(
    repo_root: pathlib.Path,
    bump: str,
    release_date: str,
    image_repo: str = "cupeler/cupeler",
    require_current_tagged: bool = False,
) -> dict[str, str]:
    """Update workspace version, docs/manifests (stable only), and CHANGELOG.md."""
    current = read_workspace_version((repo_root / "Cargo.toml").read_text(encoding="utf-8"))
    target = bump_semver(current, bump)
    tag = f"v{target}"
    prerelease = is_prerelease(target)

    if require_current_tagged and not _tag_exists(repo_root, f"v{current}"):
        raise ValueError(
            f"current workspace version '{current}' has no tag 'v{current}' yet. "
            f"Release v{current} first (see 'Cutting an Already-Bumped Release' in docs/releasing.md) "
            f"before preparing '{tag}'."
        )
    if _tag_exists(repo_root, tag):
        raise ValueError(f"target tag '{tag}' already exists")

    _update_cargo_toml(repo_root, current, target)
    if not prerelease:
        _update_release_docs(repo_root, target)
    _update_changelog(repo_root, target, release_date)
    verify_release_files(repo_root, target, image_repo=image_repo)

    return {
        "previous_version": current,
        "version": target,
        "tag": tag,
        "prerelease": "true" if prerelease else "false",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--version",
        required=True,
        help="patch, minor, major, or an explicit SemVer version (e.g. 0.2.1 or 0.3.0-rc.1)",
    )
    parser.add_argument(
        "--date",
        default=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"),
        help="Release date in YYYY-MM-DD format (default: UTC today)",
    )
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--image-repo", default="cupeler/cupeler")
    parser.add_argument("--require-current-tagged", action="store_true")
    parser.add_argument("--github-output", default=None)
    args = parser.parse_args()

    try:
        datetime.date.fromisoformat(args.date)
        result = prepare_release(
            pathlib.Path(args.repo_root).resolve(),
            args.version,
            args.date,
            image_repo=args.image_repo,
            require_current_tagged=args.require_current_tagged,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.github_output:
        with open(args.github_output, "a", encoding="utf-8") as fh:
            for key, value in result.items():
                fh.write(f"{key}={value}\n")
    else:
        for key, value in result.items():
            print(f"{key}={value}")
    print(
        f"OK: prepared {result['tag']} ({result['previous_version']} -> {result['version']}, "
        f"prerelease={result['prerelease']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
