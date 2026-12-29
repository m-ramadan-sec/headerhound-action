import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from check import evaluate


class TestPolicy(unittest.TestCase):
    def test_example(self):
        output, _, passed = evaluate(Path("example.json").read_bytes(), 80.0)
        self.assertTrue(passed)
        self.assertEqual(output["score"], 100)

    def test_failure_and_privacy(self):
        data = {"headers": {"Set-Cookie": ["session=fixture_only"], "Server": "fixture_only"}}
        output, summary, passed = evaluate(json.dumps(data), 100.0)
        self.assertFalse(passed)
        self.assertNotIn("fixture_only", str((output, summary)))

    def test_boundary(self):
        data = Path("example.json").read_bytes()
        self.assertTrue(evaluate(data, 100.0)[2])
        self.assertFalse(evaluate(b'{"headers":{}}', 100.0)[2])

    def test_invalid(self):
        for value in [b"{}", b"null", b"[]", b"{", b'{"headers":{"A":"value","a":"duplicate"}}']:
            with self.assertRaises(ValueError):
                evaluate(value, 0.0)

    def test_path_and_log_safety(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "large.json").write_bytes(b"x" * 1048577)
            (root / "escape.json").symlink_to(Path("example.json").resolve())
            for name in ["large.json", "../fixture_only.json", "escape.json", "/fixture_only.json"]:
                result = subprocess.run([sys.executable, "-I", "-B", "run.py"], capture_output=True,
                    env=dict(os.environ, REPORT=name, GITHUB_WORKSPACE=directory, MINIMUM="0",
                             GITHUB_OUTPUT=os.devnull, GITHUB_STEP_SUMMARY=os.devnull))
                self.assertEqual(result.returncode, 2)
                self.assertNotIn(b"fixture_only", result.stdout + result.stderr)
