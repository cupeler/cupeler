# Astra PR reviews

Astra posts one GitHub comment review per open PR head, including drafts. It starts the review with `Astra reviewed <full commit SHA>`. The summary includes findings that cannot be attached to a line in the current diff. The bot never approves, requests changes or merges PRs.

## Running the watch

The schedule starts when this workflow reaches `main` in `cupeler/cupeler`. Enable GitHub Actions and GitHub Models for the repository. The review job needs the built-in `GITHUB_TOKEN` permissions for reading contents, reading models and writing pull request comments. No personal token is needed. Use **Actions → Astra PR reviews → Run workflow** on `main` to force a check or disable that workflow to stop it.

GitHub wakes the job at minutes 7, 17, 27, 37, 47 and 57 UTC. Each wake checks the timer before querying PRs. The first scan schedules another check in 10 minutes. Each successful idle scan doubles the interval up to 1,440 minutes. A new, changed or closed PR resets it to 10 minutes. New activity during backoff is detected at the next due check. GitHub can delay scheduled runs or disable schedules in public repositories after 60 days without repository activity.

The Actions cache stores the timer, PR numbers and commit IDs. When a review is interrupted, the job also caches completed model findings and excerpt checksums for that head. The next attempt reuses matching results and rechecks line locations. It only posts once the review is complete. A cache miss starts a fresh scan. Submitted comment reviews by `vicaya` or `github-actions[bot]` with the matching Astra header and commit ID count as complete. This includes the earlier manual Astra reviews. Runs are serialized and the job checks for duplicates, closed PRs and changed heads again before posting.

## Review scope

The privileged job runs the default branch code only. It sends changed filenames and text patches to GitHub Models for source review in chunks. It never executes PR code. An update uses the diff since the previous Astra review when available. If GitHub omits patches, the review reports the coverage gap. Large diffs, exhausted model quotas and API errors may require manual attention. Check failed runs in Actions. A failed scan leaves the previous timer in place. Unfinished reviews retry at the next ten-minute check. Completed reviews remain visible on the next scan.

Changes to Astra run unit tests in a separate read-only PR job. To verify locally, run these commands from the repository root.

```sh
python3 -B -m unittest discover -s .github/astra -v
actionlint .github/workflows/astra.yml
```

With the GitHub CLI authenticated, `python3 -B .github/astra/watch.py --force` checks the live queue without calling the model or posting. It stores local state in `~/.astra-cupeler.json` unless you set `ASTRA_STATE`. The `review.py` entry point can post real reviews.
