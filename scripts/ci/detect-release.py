#!/usr/bin/env python3
"""CLI entrypoint for release detection, tag creation, and metadata checks."""

from __future__ import annotations

import argparse
import os
import pathlib
import subprocess
import sys

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from release_lib import (  # noqa: E402
    ZERO_SHA,
    check_existing_release_branch,
    compare_semver,
    crates_io_version_exists,
    detect_release,
    ensure_annotated_tag,
    get_tag_commit_sha,
    parse_semver,
    read_workspace_version,
    verify_release_files,
)


def _write_github_output(outputs: dict[str, str], output_path: str | None) -> None:
    if not output_path:
        for key, value in outputs.items():
            print(f"{key}={value}")
        return
    with open(output_path, "a", encoding="utf-8") as fh:
        for key, value in outputs.items():
            if "\n" in value or "\r" in value:
                raise ValueError(f"refusing to write multiline value for output '{key}'")
            fh.write(f"{key}={value}\n")


def _git_show_file(rev: str, path: str) -> str:
    proc = subprocess.run(
        ["git", "show", f"{rev}:{path}"],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git show {rev}:{path} failed: {proc.stderr.strip()}")
    return proc.stdout


def _ensure_commit_present(rev: str) -> None:
    check = subprocess.run(
        ["git", "cat-file", "-e", f"{rev}^{{commit}}"],
        check=False,
        capture_output=True,
    )
    if check.returncode == 0:
        return
    fetch = subprocess.run(
        ["git", "fetch", "--no-tags", "--depth=1", "origin", rev],
        check=False,
        capture_output=True,
        text=True,
    )
    if fetch.returncode != 0:
        raise RuntimeError(f"failed to fetch commit '{rev}': {fetch.stderr.strip()}")


def _cmd_detect() -> int:
    event_name = os.environ["EVENT_NAME"]
    ref_name = os.environ["REF_NAME"]
    full_ref = os.environ["FULL_REF"]
    sha = os.environ["GITHUB_SHA"]
    before_sha = os.environ.get("BEFORE_SHA", "")
    repository = os.environ["REPOSITORY"]
    token = os.environ["GH_TOKEN"]
    api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    input_tag = os.environ.get("INPUT_TAG", "")
    input_create_tag = os.environ.get("INPUT_CREATE_TAG", "false")
    input_publish_crates = os.environ.get("INPUT_PUBLISH_CRATES", "true")
    input_publish_deprecated = os.environ.get("INPUT_PUBLISH_DEPRECATED_CUPELER_ESR", "false")
    output_path = os.environ.get("GITHUB_OUTPUT")

    head_version: str | None = None
    before_version: str | None = None
    if event_name == "push" and full_ref == "refs/heads/main":
        if not before_sha or before_sha == ZERO_SHA:
            raise RuntimeError(f"push on main has missing or zero BEFORE_SHA ('{before_sha}')")
        head_version = read_workspace_version(_git_show_file("HEAD", "Cargo.toml"))
        _ensure_commit_present(before_sha)
        before_version = read_workspace_version(_git_show_file(before_sha, "Cargo.toml"))
    elif event_name == "workflow_dispatch" and full_ref == "refs/heads/main":
        head_version = read_workspace_version(_git_show_file("HEAD", "Cargo.toml"))

    ua = f"cupeler-release ({repository})"
    result = detect_release(
        event_name=event_name,
        ref_name=ref_name,
        full_ref=full_ref,
        sha=sha,
        repository=repository,
        input_tag=input_tag,
        input_create_tag=input_create_tag,
        input_publish_crates=input_publish_crates,
        input_publish_deprecated_cupeler_esr=input_publish_deprecated,
        head_version=head_version,
        before_version=before_version,
        tag_commit_fn=lambda tag: get_tag_commit_sha(api_url, token, repository, tag),
        crate_exists_fn=lambda crate, ver: crates_io_version_exists(crate, ver, ua),
    )
    _write_github_output(result, output_path)
    if result["should_release"] == "true":
        print(
            f"OK: releasing {result['tag']} from {result['target_ref']} "
            f"(create_tag={result['create_tag']}, publish_crates={result['publish_crates']}, "
            f"publish_deprecated_cupeler_esr={result['publish_deprecated_cupeler_esr']})"
        )
    else:
        print(
            f"OK: skipping release (event={event_name}, ref={full_ref}, "
            f"before={before_version}, head={head_version})"
        )
    return 0


def _cmd_ensure_tag() -> int:
    repository = os.environ["REPOSITORY"]
    token = os.environ["GH_TOKEN"]
    api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    tag = os.environ["TAG"]
    commit = os.environ["COMMIT"]
    create_tag_raw = os.environ.get("CREATE_TAG", "false").strip().lower()
    if create_tag_raw not in ("true", "false"):
        raise ValueError(f"invalid CREATE_TAG '{create_tag_raw}'")
    outcome = ensure_annotated_tag(
        api_url, token, repository, tag, commit, create_tag_raw == "true"
    )
    print(f"OK: tag {tag} -> {commit} ({outcome})")
    return 0


def _cmd_verify_tree(version: str | None, image_repo: str) -> int:
    repo_root = pathlib.Path.cwd()
    target = version or read_workspace_version((repo_root / "Cargo.toml").read_text(encoding="utf-8"))
    verify_release_files(repo_root, target, image_repo=image_repo)
    print(f"OK: verified release metadata for version {target} (image_repo={image_repo})")
    return 0


def _cmd_check_version_bump(base: str, head: str) -> int:
    output_path = os.environ.get("GITHUB_OUTPUT")
    if not base or base == ZERO_SHA:
        _write_github_output({"bumped": "false", "version": ""}, output_path)
        print("OK: no base commit available; skipping version-bump check")
        return 0
    _ensure_commit_present(base)
    base_ver = read_workspace_version(_git_show_file(base, "Cargo.toml"))
    head_ver = read_workspace_version(_git_show_file(head, "Cargo.toml"))
    bumped = False
    if head_ver != base_ver:
        parse_semver(head_ver)
        bumped = compare_semver(head_ver, base_ver) > 0
    _write_github_output(
        {"bumped": "true" if bumped else "false", "version": head_ver if bumped else ""},
        output_path,
    )
    if bumped:
        print(f"OK: detected version bump {base_ver} -> {head_ver}")
    else:
        print(f"OK: no version bump ({base_ver} -> {head_ver})")
    return 0


def _cmd_check_release_branch() -> int:
    branch = os.environ["BRANCH"]
    remote_sha = os.environ.get("REMOTE_SHA", "")
    overwrite_raw = os.environ.get("OVERWRITE_EXISTING_BRANCH", "false").strip().lower()
    if overwrite_raw not in ("true", "false"):
        raise ValueError(f"invalid OVERWRITE_EXISTING_BRANCH '{overwrite_raw}'")
    existing_pr_url = os.environ.get("EXISTING_PR_URL", "").strip() or None
    action = check_existing_release_branch(
        branch, remote_sha, overwrite_raw == "true", existing_pr_url
    )
    print(f"OK: release branch '{branch}' action={action}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mode",
        required=True,
        choices=(
            "detect",
            "ensure-tag",
            "verify-tree",
            "check-version-bump",
            "check-release-branch",
        ),
    )
    parser.add_argument("--version", default=None)
    parser.add_argument("--image-repo", default="cupeler/cupeler")
    parser.add_argument("--base", default="")
    parser.add_argument("--head", default="HEAD")
    args = parser.parse_args()

    try:
        if args.mode == "detect":
            return _cmd_detect()
        if args.mode == "ensure-tag":
            return _cmd_ensure_tag()
        if args.mode == "verify-tree":
            return _cmd_verify_tree(args.version, args.image_repo)
        if args.mode == "check-version-bump":
            return _cmd_check_version_bump(args.base, args.head)
        if args.mode == "check-release-branch":
            return _cmd_check_release_branch()
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
