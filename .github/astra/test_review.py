import subprocess
import unittest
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
