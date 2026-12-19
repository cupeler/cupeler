import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import review
from test_watch import A, B


class ReviewTests(unittest.TestCase):
    def test_position_mapping(self):
        patch_text = "@@ -10,2 +10,3 @@\n keep\n-old\n+new\n+next\n@@ -52 +53 @@\n+end"
        chunks = list(review.excerpts(patch_text, limit=25))
        self.assertGreater(len(chunks), 1)
        self.assertEqual(set.union(*(added for _, added in chunks)), {11, 12, 53})

    @patch("watch.api")
    def test_force_push(self, api):
        api.side_effect = [subprocess.CalledProcessError(1, "gh"), [{"filename": "x"}]]
        files, scope, anchors = review.changed_files(2, B, A)
        self.assertEqual(scope, "full pull request")
        self.assertEqual(len(files), 1)
        self.assertIsNone(anchors)

    @patch("watch.post")
    @patch("review.infer")
    @patch("watch.api")
    def test_only_anchor_added_lines(self, api, infer, post):
        delta = [{"filename": "test.rs", "patch": "@@ -5 +5,2 @@\n-x\n+y\n+z"}]
        current = [{"filename": "test.rs", "patch": "@@ -5 +5,2 @@\n+y\n z"}]
        api.side_effect = [{"status": "ahead", "files": delta}, current]
        infer.return_value = [{"line": 5, "title": "Fix this condition", "body": "problem"},
                              {"line": 6, "body": "restored base line"},
                              {"line": 24, "body": "see @other https://example.com"}]
        review.review(2, B, A)
        number, sha, summary, comments = post.call_args.args
        self.assertEqual((number, sha), (2, B))
        self.assertEqual(comments, [{"path": "test.rs", "line": 5, "body": "problem"}])
        self.assertIn(A[:12], summary)
        self.assertIn("Fix this condition", summary)
        self.assertIn("restored base line", summary)
        self.assertNotIn("@other", summary)
        self.assertNotIn("https://", summary)

    @patch("watch.post")
    @patch("review.infer")
    @patch("watch.api", return_value=[{"filename": "logo.png"}])
    def test_no_text_is_reported_without_claiming_a_clean_review(self, api, infer, post):
        review.review(1, A, None)
        infer.assert_not_called()
        self.assertIn("no text", post.call_args.args[2])
        self.assertNotIn("No actionable findings", post.call_args.args[2])

    @patch("watch.post")
    @patch("review.infer", side_effect=TimeoutError())
    @patch("watch.api", return_value=[{"filename": "test.rs", "patch": "@@ -0,0 +1 @@\n+x"}])
    def test_no_post_on_error(self, api, infer, post):
        with self.assertRaises(TimeoutError):
            review.review(1, A, None)
        post.assert_not_called()

    @patch("builtins.print")
    @patch("review.time.sleep")
    @patch("watch.post")
    @patch("review.infer")
    @patch("watch.api")
    def test_resume_after_interrupted_run(self, api, infer, post, sleep, output):
        files = [{"filename": name, "patch": "@@ -0,0 +1 @@\n+sample"}
                 for name in ("a.rs", "b.rs")]
        pulls = [{"number": 1, "head": {"sha": A}}]
        api.side_effect = [pulls, [], files, pulls, [], files]
        infer.side_effect = [[{"line": 1, "body": "first"}], TimeoutError(), []]
        post.return_value = "posted"
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "astra" / "state.json"
            with patch.dict(os.environ, ASTRA_STATE=str(path),
                            GITHUB_EVENT_NAME="schedule", GITHUB_OUTPUT=folder + "/output"):
                with patch("review.time.time", return_value=420):
                    with self.assertRaisesRegex(RuntimeError, "Pending reviews"):
                        review.main()
                post.assert_not_called()
                progress = path.with_suffix(".drafts.json")
                self.assertNotIn("sample", progress.read_text())
                with patch("review.time.time", return_value=1020):
                    review.main()
                self.assertEqual(json.loads(progress.read_text()), {})
        self.assertEqual([c.args[0] for c in infer.call_args_list], ["a.rs", "b.rs", "b.rs"])
        post.assert_called_once()
        self.assertEqual(post.call_args.args[3], [{"path": "a.rs", "line": 1, "body": "first"}])
