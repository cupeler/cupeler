import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import watch

A, B = "a" * 40, "b" * 40


def pull(sha=A, number=1):
    return {"state": "open", "head": {"sha": sha}, "number": number}


def review(sha=A, author="vicaya"):
    return {"state": "COMMENTED", "user": {"login": author}, "commit_id": sha,
            "body": f"Astra reviewed {sha}\n\nExample"}


class WatchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name) / "state.json"
        stub = patch("watch.api")
        self.api = stub.start()
        self.addCleanup(stub.stop)

    def test_restart_and_backoff(self):
        self.api.return_value = []
        now = 100
        for minutes in [10, 20, 40, 80, 160, 320, 640, 1280, 1440, 1440]:
            result = watch.check(self.state, now=now)
            self.assertEqual(result["minutes"], minutes)
            now += minutes * 60
            self.assertEqual(result["due"], now)
            self.api.reset_mock()
            self.assertTrue(watch.check(self.state, now=now-1)["skipped"])
            self.api.assert_not_called()
        self.api.side_effect = [[pull()], []]
        result = watch.check(self.state, now=now)
        self.assertEqual(result["minutes"], 10)
        self.assertEqual(result["pending"], [{"number": 1, "sha": A, "previous": None}])

    def test_update_and_retry(self):
        self.api.side_effect = [[pull()], [review()], [pull(B)], [review()],
                                [pull(B)], [review()], [pull(B)], [review(B, "github-actions[bot]")]]
        self.assertFalse(watch.check(self.state, now=0)["pending"])
        for now in (600, 1200):
            result = watch.check(self.state, now=now)
            self.assertEqual(result["minutes"], 10)
            self.assertEqual(result["pending"], [{"number": 1, "sha": B, "previous": A}])
        self.assertFalse(watch.check(self.state, now=1800)["pending"])

    def test_no_duplicate_or_stale_posts(self):
        self.api.side_effect = [[review()], [], pull(B)]
        self.assertEqual(watch.post(1, A, "Summary", []), "Already reviewed")
        self.assertEqual(watch.post(1, A, "Summary", []), "Closed or superseded")
        self.assertTrue(all("payload" not in c.kwargs for c in self.api.call_args_list))

    def test_comment(self):
        self.api.side_effect = [[review(A, "outsider")], pull(), {"html_url": "example"}]
        comment = {"path": "file.rs", "line": 7, "body": "Finding"}
        self.assertEqual(watch.post(1, A, "Summary", [comment]), "example")
        self.api.assert_called_with("pulls/1/reviews", payload={
            "commit_id": A, "event": "COMMENT", "body": f"Astra reviewed {A}\n\nSummary",
            "comments": [dict(comment, side="RIGHT")]})

    def test_transient_error(self):
        self.api.side_effect = RuntimeError()
        with self.assertRaises(RuntimeError):
            watch.check(self.state)
        self.assertFalse(self.state.exists())


if __name__ == "__main__":
    unittest.main()
