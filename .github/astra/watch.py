"""Check cupeler/cupeler once, using GitHub reviews as the durable record."""
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

REPO = "cupeler/cupeler"
MINUTES = 10
LIMIT = 24 * 60
REVIEWERS = {"vicaya", "github-actions[bot]"}
SHA = re.compile("[0-9a-f]{40}")


def api(route, *, pages=False, payload=None):
    cmd = ["gh", "api", f"repos/{REPO}/{route}"]
    if pages:
        cmd += ["--paginate"]
    if payload is not None:
        cmd += ["--method", "POST", "--input", "-"]
    raw = subprocess.check_output(
        cmd, text=True, timeout=90, input=None if payload is None else json.dumps(payload)
    )
    if not pages:
        return json.loads(raw)
    # gh emits a sequence of arrays (including on versions without --slurp).
    items = []
    decoder = json.JSONDecoder()
    offset = 0
    for_page = re.compile(r"\S")
    while start := for_page.search(raw, offset):
        page, offset = decoder.raw_decode(raw, start.start())
        items.extend(page)
    return items


def reviews(number):
    result = []
    for review in api(f"pulls/{number}/reviews?per_page=100", pages=True):
        sha = review["commit_id"]
        if (
            sha and SHA.fullmatch(sha)
            and review["state"] == "COMMENTED"
            and (review.get("user") or {}).get("login") in REVIEWERS
            and (review.get("body") or "").splitlines()[:1] == [f"Astra reviewed {sha}"]
        ):
            result.append(sha)
    return result


def check(path, *, now=None, force=False):
    now = int(time.time()) if now is None else now
    state = json.loads(path.read_text()) if path.exists() else {}
    if not force and now < state.get("due", 0):
        return {"skipped": True, "due": state["due"], "pending": []}

    pulls = api("pulls?state=open&per_page=100", pages=True)
    heads = {str(p["number"]): p["head"]["sha"] for p in pulls}
    done = {}
    pending = []
    for number, sha in heads.items():
        if state.get("done", {}).get(number) == sha:
            done[number] = sha
            continue
        seen = reviews(number)
        if sha in seen:
            done[number] = sha
        else:
            pending.append({"number": int(number), "sha": sha,
                            "previous": seen[-1] if seen else None})

    delay = MINUTES
    if heads == state.get("heads") and not pending:
        delay = min(LIMIT, state["minutes"] * 2)
    state = {"heads": heads, "done": done, "minutes": delay, "due": now + 60 * delay}
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state) + "\n")
    tmp.replace(path)
    return {"skipped": False, "due": state["due"], "minutes": delay, "pending": pending}


def post(number, sha, summary, comments):
    if not isinstance(number, int) or number < 1 or not SHA.fullmatch(sha):
        raise ValueError("Invalid PR or commit")
    if not summary.strip():
        raise ValueError("Write a summary")
    if sha in reviews(number):
        return "Already reviewed"
    pr = api(f"pulls/{number}")
    if pr["state"] != "open" or pr["head"]["sha"] != sha:
        return "Closed or superseded"
    body = {
        "event": "COMMENT",
        "commit_id": sha,
        "body": f"Astra reviewed {sha}\n\n{summary.strip()}",
    }
    if comments:
        body["comments"] = [
            {"path": c["path"], "line": c["line"], "side": "RIGHT", "body": c["body"]}
            for c in comments
        ]
    return api(f"pulls/{number}/reviews", payload=body)["html_url"]


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--force"]):
        sys.exit("Usage: watch.py [--force]")
    path = Path(os.getenv("ASTRA_STATE", Path.home() / ".astra-cupeler.json"))
    print(json.dumps(check(path, force="--force" in sys.argv)))
