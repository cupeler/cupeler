"""Shared SemVer, release-metadata, and GitHub/crates.io helpers for CI."""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import tomllib
import urllib.error
import urllib.request
from typing import Any, Callable

PUBLISHED_CRATES = (
    "cupeler",
    "cupeler-k8s-model",
    "cupeler-kube-runtime",
    "cupeler-kine-harness",
)
UNPUBLISHED_INTERNAL_CRATES = (
    "cupeler-types",
    "cupeler-core",
    "cupeler-sandbox",
    "cupeler-controller",
)
ALL_INTERNAL_DEP_CRATES = PUBLISHED_CRATES + UNPUBLISHED_INTERNAL_CRATES

_NUM_IDENT = r"(?:0|[1-9][0-9]*)"
_PRE_IDENT = r"(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
SEMVER_RE = re.compile(
    rf"^({_NUM_IDENT})\.({_NUM_IDENT})\.({_NUM_IDENT})"
    rf"(?:-({_PRE_IDENT}(?:\.{_PRE_IDENT})*))?$"
)
TAG_RE = re.compile(r"^v(.+)$")
IMAGE_LINE_RE = re.compile(r"^\s*image:\s*(ghcr\.io/[^\s]+)\s*$", re.MULTILINE)
ZERO_SHA = "0" * 40

PreIdent = tuple[int, int | str]
ParsedSemver = tuple[int, int, int, tuple[PreIdent, ...] | None]
RequestFn = Callable[[str, str, str, str, dict[str, Any] | None], tuple[int, Any, str]]
HttpGetFn = Callable[[str, str], tuple[int, str]]


def parse_semver(version: str) -> ParsedSemver:
    """Parse a strict SemVer 2.0.0 version (without build metadata or leading `v`)."""
    match = SEMVER_RE.fullmatch(version)
    if not match:
        raise ValueError(f"invalid SemVer version '{version}'")
    major, minor, patch = int(match.group(1)), int(match.group(2)), int(match.group(3))
    pre_raw = match.group(4)
    if pre_raw is None:
        return (major, minor, patch, None)
    idents: list[PreIdent] = []
    for part in pre_raw.split("."):
        if part.isdigit():
            idents.append((0, int(part)))
        else:
            idents.append((1, part))
    return (major, minor, patch, tuple(idents))


def compare_semver(left: str, right: str) -> int:
    """Compare two SemVer strings, returning -1, 0, or 1."""
    l_maj, l_min, l_pat, l_pre = parse_semver(left)
    r_maj, r_min, r_pat, r_pre = parse_semver(right)
    if (l_maj, l_min, l_pat) != (r_maj, r_min, r_pat):
        return -1 if (l_maj, l_min, l_pat) < (r_maj, r_min, r_pat) else 1
    if l_pre == r_pre:
        return 0
    if l_pre is None:
        return 1
    if r_pre is None:
        return -1
    for l_id, r_id in zip(l_pre, r_pre):
        if l_id != r_id:
            return -1 if l_id < r_id else 1
    return -1 if len(l_pre) < len(r_pre) else 1


def is_prerelease(version: str) -> bool:
    """Return True if a valid SemVer version has a prerelease suffix."""
    return parse_semver(version)[3] is not None


def parse_tag(tag: str) -> str:
    """Validate a `vX.Y.Z` (or `vX.Y.Z-prerelease`) tag and return the version."""
    match = TAG_RE.fullmatch(tag)
    if not match:
        raise ValueError(f"invalid release tag '{tag}'; expected vX.Y.Z or vX.Y.Z-prerelease")
    version = match.group(1)
    parse_semver(version)
    return version


def bump_semver(current: str, bump: str) -> str:
    """Compute the next version from `patch`, `minor`, `major`, or an explicit SemVer."""
    major, minor, patch, pre = parse_semver(current)
    raw = bump.strip()
    if raw in ("patch", "minor", "major"):
        if pre is not None:
            raise ValueError(
                f"current version '{current}' is a prerelease; specify an explicit target version"
            )
        if raw == "patch":
            return f"{major}.{minor}.{patch + 1}"
        if raw == "minor":
            return f"{major}.{minor + 1}.0"
        return f"{major + 1}.0.0"

    target = raw[1:] if raw.startswith("v") else raw
    parse_semver(target)
    if compare_semver(target, current) <= 0:
        raise ValueError(
            f"target version '{target}' must be strictly newer than current version '{current}'"
        )
    return target


def read_workspace_version(cargo_toml_text: str) -> str:
    """Read `[workspace.package].version` from a workspace Cargo.toml string."""
    data = tomllib.loads(cargo_toml_text)
    version = data.get("workspace", {}).get("package", {}).get("version")
    if not isinstance(version, str) or not version:
        raise ValueError("missing [workspace.package].version in Cargo.toml")
    return version


def verify_release_files(
    repo_root: pathlib.Path,
    version: str,
    image_repo: str = "cupeler/cupeler",
) -> None:
    """Verify lockstep Cargo.toml versions, deployment image, LICENSE copies, and changelog."""
    parse_semver(version)
    cargo_toml = tomllib.loads((repo_root / "Cargo.toml").read_text(encoding="utf-8"))
    ws_version = cargo_toml.get("workspace", {}).get("package", {}).get("version")
    if ws_version != version:
        raise ValueError(
            f"Cargo.toml [workspace.package].version is '{ws_version}', expected '{version}'"
        )

    ws_deps = cargo_toml.get("workspace", {}).get("dependencies", {})
    seen_internal: set[str] = set()
    for name, spec in ws_deps.items():
        if isinstance(spec, dict) and str(spec.get("path", "")).startswith("crates/"):
            seen_internal.add(name)
            dep_version = spec.get("version")
            if dep_version != version:
                raise ValueError(
                    f"Cargo.toml [workspace.dependencies].{name}.version is '{dep_version}', expected '{version}'"
                )

    missing_internal = sorted(set(ALL_INTERNAL_DEP_CRATES) - seen_internal)
    if missing_internal:
        raise ValueError(
            f"Cargo.toml [workspace.dependencies] missing internal crate(s): {', '.join(missing_internal)}"
        )

    deploy_text = (repo_root / "deploy" / "deployment.yaml").read_text(encoding="utf-8")
    matches = IMAGE_LINE_RE.findall(deploy_text)
    if len(matches) != 1:
        raise ValueError(
            f"expected exactly 1 ghcr.io image line in deploy/deployment.yaml, matched {len(matches)}"
        )
    if not is_prerelease(version):
        expected_image = f"ghcr.io/{image_repo}:v{version}"
        if matches[0] != expected_image:
            raise ValueError(
                f"deploy/deployment.yaml image '{matches[0]}' != expected '{expected_image}'"
            )

    root_license = (repo_root / "LICENSE").read_bytes()
    for crate in PUBLISHED_CRATES:
        crate_license_path = repo_root / "crates" / crate / "LICENSE"
        if not crate_license_path.is_file() or crate_license_path.read_bytes() != root_license:
            raise ValueError(
                f"crates/{crate}/LICENSE is missing or differs from workspace LICENSE"
            )

    script = repo_root / "scripts" / "ci" / "extract-changelog.sh"
    changelog = repo_root / "CHANGELOG.md"
    proc = subprocess.run(
        ["sh", str(script), version, str(changelog)],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        raise ValueError(f"extract-changelog.sh failed for '{version}': {detail}")
    if not proc.stdout.strip():
        raise ValueError(f"CHANGELOG.md section for '{version}' is empty")


def github_api_request(
    api_url: str,
    token: str,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
) -> tuple[int, Any, str]:
    """Perform a GitHub REST API request, returning `(status, json_or_none, raw_body)`."""
    url = f"{api_url.rstrip('/')}/{path.lstrip('/')}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "cupeler-release-scripts",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            status = resp.status
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        status = err.code
    parsed: Any = None
    if raw:
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = None
    return status, parsed, raw


def http_get_text(url: str, user_agent: str) -> tuple[int, str]:
    """Perform a simple HTTP GET returning `(status, body)` without raising on HTTP status."""
    req = urllib.request.Request(url, headers={"User-Agent": user_agent}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", errors="replace")


def get_tag_commit_sha(
    api_url: str,
    token: str,
    repo: str,
    tag: str,
    *,
    request_fn: RequestFn = github_api_request,
) -> str | None:
    """Resolve `refs/tags/<tag>` to its peeled commit SHA, or None if missing."""
    status, data, raw = request_fn(api_url, token, "GET", f"repos/{repo}/git/ref/tags/{tag}", None)
    if status == 404:
        return None
    if status != 200 or not isinstance(data, dict):
        raise RuntimeError(f"failed to read tag ref '{tag}' (HTTP {status}): {raw}")

    obj = data.get("object")
    if not isinstance(obj, dict):
        raise RuntimeError(f"malformed ref response for tag '{tag}': {raw}")

    for _ in range(5):
        obj_type = obj.get("type")
        obj_sha = obj.get("sha")
        if not isinstance(obj_sha, str) or not obj_sha:
            raise RuntimeError(f"missing object sha while peeling tag '{tag}': {raw}")
        if obj_type == "commit":
            return obj_sha
        if obj_type != "tag":
            raise RuntimeError(f"unexpected git object type '{obj_type}' for tag '{tag}'")
        t_status, t_data, t_raw = request_fn(
            api_url, token, "GET", f"repos/{repo}/git/tags/{obj_sha}", None
        )
        if t_status != 200 or not isinstance(t_data, dict):
            raise RuntimeError(f"failed to peel annotated tag '{tag}' (HTTP {t_status}): {t_raw}")
        next_obj = t_data.get("object")
        if not isinstance(next_obj, dict):
            raise RuntimeError(f"malformed tag object for '{tag}': {t_raw}")
        obj = next_obj

    raise RuntimeError(f"exceeded tag-peeling limit for tag '{tag}'")


def ensure_annotated_tag(
    api_url: str,
    token: str,
    repo: str,
    tag: str,
    commit: str,
    create_tag: bool,
    *,
    request_fn: RequestFn = github_api_request,
) -> str:
    """Ensure annotated tag `tag` exists and points to `commit`; never move an existing tag."""
    parse_tag(tag)
    existing = get_tag_commit_sha(api_url, token, repo, tag, request_fn=request_fn)
    if existing is not None:
        if existing != commit:
            raise RuntimeError(
                f"tag '{tag}' already exists pointing to '{existing}', expected '{commit}'"
            )
        return "existing"
    if not create_tag:
        raise RuntimeError(f"tag '{tag}' does not exist and create_tag is false")

    status, data, raw = request_fn(
        api_url,
        token,
        "POST",
        f"repos/{repo}/git/tags",
        {"tag": tag, "message": f"Release {tag}", "object": commit, "type": "commit"},
    )
    if status != 201 or not isinstance(data, dict) or not isinstance(data.get("sha"), str):
        raise RuntimeError(f"failed to create annotated tag object '{tag}' (HTTP {status}): {raw}")
    tag_sha = data["sha"]

    ref_status, _, ref_raw = request_fn(
        api_url,
        token,
        "POST",
        f"repos/{repo}/git/refs",
        {"ref": f"refs/tags/{tag}", "sha": tag_sha},
    )
    if ref_status == 201:
        return "created"
    if ref_status == 422 and "Reference already exists" in ref_raw:
        raced = get_tag_commit_sha(api_url, token, repo, tag, request_fn=request_fn)
        if raced != commit:
            raise RuntimeError(
                f"tag '{tag}' was created concurrently pointing to '{raced}', expected '{commit}'"
            )
        return "existing"
    raise RuntimeError(f"failed to create tag ref 'refs/tags/{tag}' (HTTP {ref_status}): {ref_raw}")


def crates_io_version_exists(
    crate: str,
    version: str,
    user_agent: str,
    *,
    http_get_fn: HttpGetFn = http_get_text,
) -> bool:
    """Return True if `crate@version` exists on crates.io, False on 404, raising otherwise."""
    url = f"https://crates.io/api/v1/crates/{crate}/{version}"
    status, body = http_get_fn(url, user_agent)
    if status == 200:
        return True
    if status == 404:
        return False
    raise RuntimeError(
        f"unexpected HTTP {status} checking crates.io for {crate} {version}: {body}"
    )


def check_existing_release_branch(
    branch: str,
    remote_sha: str | None,
    overwrite: bool,
    existing_pr_url: str | None = None,
) -> str:
    """Decide whether to create or overwrite a release branch; fail closed by default."""
    cleaned_sha = (remote_sha or "").strip()
    if not cleaned_sha:
        return "create"
    if overwrite:
        return "overwrite"
    location = (
        f"open PR {existing_pr_url}"
        if existing_pr_url
        else f"existing remote branch '{branch}' ({cleaned_sha[:12]})"
    )
    raise ValueError(
        f"release branch '{branch}' already exists on origin ({location}). "
        "Refusing to overwrite it so manual edits (such as CHANGELOG.md updates) are preserved. "
        "Edit the existing Release PR directly, delete the branch, or re-run Prepare Release PR "
        "with overwrite_existing_branch=true to discard manual edits and reset from main."
    )


def _parse_bool_input(name: str, value: str, *, default: bool = False) -> bool:
    cleaned = value.strip().lower()
    if cleaned == "":
        return default
    if cleaned == "true":
        return True
    if cleaned == "false":
        return False
    raise ValueError(f"invalid {name} value '{value}'; expected true or false")


def _no_release(image_repo: str) -> dict[str, str]:
    return {
        "should_release": "false",
        "tag": "",
        "version": "",
        "target_ref": "",
        "create_tag": "false",
        "prerelease": "false",
        "image_repo": image_repo,
        "publish_crates": "false",
        "publish_deprecated_cupeler_esr": "false",
    }


def detect_release(
    *,
    event_name: str,
    ref_name: str,
    full_ref: str,
    sha: str,
    repository: str,
    input_tag: str = "",
    input_create_tag: str = "false",
    input_publish_crates: str = "true",
    input_publish_deprecated_cupeler_esr: str = "false",
    head_version: str | None = None,
    before_version: str | None = None,
    tag_commit_fn: Callable[[str], str | None],
    crate_exists_fn: Callable[[str, str], bool],
) -> dict[str, str]:
    """Decide whether and how `release.yml` should run for the given event."""
    image_repo = repository.lower()

    if event_name == "push" and full_ref.startswith("refs/tags/"):
        version = parse_tag(ref_name)
        return {
            "should_release": "true",
            "tag": ref_name,
            "version": version,
            "target_ref": f"refs/tags/{ref_name}",
            "create_tag": "false",
            "prerelease": "true" if is_prerelease(version) else "false",
            "image_repo": image_repo,
            "publish_crates": "true",
            "publish_deprecated_cupeler_esr": "false",
        }

    if event_name == "push" and full_ref == "refs/heads/main":
        if head_version is None or before_version is None:
            raise ValueError("push on main requires both head_version and before_version")
        if head_version == before_version:
            return _no_release(image_repo)
        parse_semver(head_version)
        if compare_semver(head_version, before_version) <= 0:
            return _no_release(image_repo)
        tag = f"v{head_version}"
        if tag_commit_fn(tag) is not None:
            return _no_release(image_repo)
        return {
            "should_release": "true",
            "tag": tag,
            "version": head_version,
            "target_ref": sha,
            "create_tag": "true",
            "prerelease": "true" if is_prerelease(head_version) else "false",
            "image_repo": image_repo,
            "publish_crates": "true",
            "publish_deprecated_cupeler_esr": "false",
        }

    if event_name == "workflow_dispatch":
        create_tag = _parse_bool_input("create_tag", input_create_tag, default=False)
        publish_crates = _parse_bool_input("publish_crates", input_publish_crates, default=True)
        publish_deprecated = _parse_bool_input(
            "publish_deprecated_cupeler_esr",
            input_publish_deprecated_cupeler_esr,
            default=False,
        )

        cleaned_tag = input_tag.strip()
        if cleaned_tag == "":
            if full_ref != "refs/heads/main":
                raise ValueError(
                    f"workflow_dispatch with blank tag requires ref refs/heads/main, got '{full_ref}'"
                )
            if head_version is None:
                raise ValueError("missing head_version for workflow_dispatch on main")
            version = head_version
            parse_semver(version)
            tag = f"v{version}"
        else:
            version = parse_tag(cleaned_tag)
            tag = cleaned_tag
            if full_ref != "refs/heads/main" and full_ref != f"refs/tags/{tag}":
                raise ValueError(
                    f"workflow_dispatch for '{tag}' must run from refs/heads/main or refs/tags/{tag}, got '{full_ref}'"
                )

        existing_commit = tag_commit_fn(tag)
        if existing_commit is not None:
            if create_tag and existing_commit != sha:
                raise ValueError(
                    f"tag '{tag}' already exists at '{existing_commit}' (refusing to move to '{sha}')"
                )
            target_ref = f"refs/tags/{tag}"
            should_create_tag = False
        else:
            if not create_tag:
                raise ValueError(
                    f"tag '{tag}' does not exist yet; re-run workflow_dispatch from main with create_tag=true"
                )
            if full_ref != "refs/heads/main":
                raise ValueError(
                    f"creating missing tag '{tag}' requires running workflow_dispatch from refs/heads/main, got '{full_ref}'"
                )
            if head_version != version:
                raise ValueError(
                    f"main workspace version '{head_version}' does not match requested tag '{tag}'"
                )
            target_ref = sha
            should_create_tag = True

        if publish_deprecated:
            if version != "0.2.0":
                raise ValueError(
                    f"publish_deprecated_cupeler_esr is only allowed for version 0.2.0, got '{version}'"
                )
            if not publish_crates and not crate_exists_fn("cupeler", "0.2.0"):
                raise ValueError(
                    "publish_deprecated_cupeler_esr=true with publish_crates=false requires cupeler 0.2.0 to already be published on crates.io"
                )

        return {
            "should_release": "true",
            "tag": tag,
            "version": version,
            "target_ref": target_ref,
            "create_tag": "true" if should_create_tag else "false",
            "prerelease": "true" if is_prerelease(version) else "false",
            "image_repo": image_repo,
            "publish_crates": "true" if publish_crates else "false",
            "publish_deprecated_cupeler_esr": "true" if publish_deprecated else "false",
        }

    raise ValueError(f"unsupported release trigger: event='{event_name}', ref='{full_ref}'")
