import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from check import evaluate


class TestPolicy(unittest.TestCase):
    def test_example(self):
        output, _, passed = evaluate(Path("example.json").read_bytes(), 80.0)
        self.assertTrue(passed)
        self.assertEqual(output["score"], 100)

    def test_failure_and_privacy(self):
        data = {
            "headers": {
                "Set-Cookie": ["session=fixture_only"],
                "Server": "fixture_only",
            }
        }
        output, summary, passed = evaluate(json.dumps(data), 100.0)
        self.assertFalse(passed)
        self.assertNotIn("fixture_only", str((output, summary)))

    def test_boundary(self):
        data = Path("example.json").read_bytes()
        self.assertTrue(evaluate(data, 100.0)[2])
        self.assertFalse(evaluate(b'{"headers":{}}', 100.0)[2])

    def test_invalid(self):
        for value in [
            b"{}",
            b"null",
            b"[]",
            b"{",
            b'{"headers":{"A":"value","a":"duplicate"}}',
        ]:
            with self.assertRaises(ValueError):
                evaluate(value, 0.0)

    def test_path_and_log_safety(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "large.json").write_bytes(b"x" * 1048577)
            (root / "escape.json").symlink_to(Path("example.json").resolve())
            for name in [
                "large.json",
                "../fixture_only.json",
                "escape.json",
                "/fixture_only.json",
            ]:
                result = subprocess.run(
                    [sys.executable, "-I", "-B", "run.py"],
                    capture_output=True,
                    check=False,
                    env=dict(
                        os.environ,
                        REPORT=name,
                        GITHUB_WORKSPACE=directory,
                        MINIMUM="0",
                        GITHUB_OUTPUT=os.devnull,
                        GITHUB_STEP_SUMMARY=os.devnull,
                    ),
                )
                self.assertEqual(result.returncode, 2)
                self.assertNotIn(b"fixture_only", result.stdout + result.stderr)


class TestReportReview(unittest.TestCase):
    def run_action(self, report, status, **inputs):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            env = {
                "GITHUB_WORKSPACE": str(Path.cwd()),
                "REPORT": report,
                "MINIMUM": "0",
                "GITHUB_OUTPUT": str(temp / "outputs"),
                "GITHUB_STEP_SUMMARY": str(temp / "summary"),
                "RUNNER_TEMP": directory,
                **inputs,
            }
            result = subprocess.run(
                [sys.executable, "-I", "-B", "run.py"],
                capture_output=True,
                env=env,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, status, result.stdout + result.stderr)
            self.assertNotIn("fixture_only", result.stdout + result.stderr)
            if status == 2:
                self.assertFalse((temp / "outputs").exists())
                return None
            outputs = dict(
                line.split("=", 1) for line in (temp / "outputs").read_text().splitlines()
            )
            summary = (temp / "summary").read_text()
            sarif = None
            if "sarif" in outputs:
                self.assertEqual(Path(outputs["sarif"]).parent.resolve(), temp.resolve())
                sarif = json.loads(Path(outputs["sarif"]).read_text())
            self.assertNotIn("shop.example.test", str((summary, sarif, outputs)))
            return outputs, summary, sarif

    def test_equal_score(self):
        out, summary, doc = self.run_action(
            "examples/current.json",
            1,
            HH_BASELINE="examples/baseline.json",
            HH_CONFIG="examples/policy.json",
            HH_SOURCE="examples/current.json",
        )
        self.assertEqual(out["regressions"], "1")
        self.assertEqual(out["score"], "100")
        self.assertIn("BASELINE_HEADER_WEAKENED", summary)
        self.assertEqual(doc["runs"][0]["results"][0]["ruleId"], "BASELINE_HEADER_WEAKENED")
        self.run_action(
            "examples/baseline.json",
            0,
            HH_BASELINE="examples/current.json",
            HH_FAIL_ON="low",
        )

    def test_reject_invalid_options(self):
        for key, value in [
            ("HH_BASELINE", "../fixture_only.json"),
            ("HH_CONFIG", "example.json"),
            ("HH_SOURCE", "../fixture_only.txt"),
            ("HH_SOURCE", "no-such-file.txt"),
            ("HH_FAIL_ON", "invalid"),
            ("MINIMUM", "nan"),
        ]:
            self.run_action("example.json", 2, **{key: value})

    def test_batch(self):
        d = json.loads(Path("examples/current.json").read_text())
        other = dict(d, target="https://shop.example.test/order", headers={})
        out, _, passed = evaluate(json.dumps({"reports": [d, other]}), 80)
        self.assertFalse(passed)
        self.assertEqual(out["responses"], 2)
        self.assertEqual(out["score"], 29)
        with self.assertRaises(ValueError):
            evaluate(json.dumps({"reports": [d, d]}), 0)

    def test_duplicate_keys(self):
        with self.assertRaises(ValueError):
            evaluate(b'{"headers":{},"headers":{}}', 0)

    def test_severity_and_csp(self):
        from check import review, summarize
        from headerhound.policy import load_policy

        data = json.loads(Path("example.json").read_text())
        data["headers"]["Content-Security-Policy"] = "default-src 'self'; script-src 'unsafe-eval'"
        reviews = review(json.dumps(data), None, load_policy("examples/policy.json"))
        self.assertFalse(summarize(reviews, 0, "high")[2])

    def test_response_bundle_policy(self):
        settings = {"HH_CONFIG": "examples/cors-policy.json", "HH_FAIL_ON": "high"}
        out, summary, sarif = self.run_action(
            "examples/responses.json",
            1,
            HH_SOURCE="examples/responses.json",
            **settings,
        )
        self.assertEqual(out["score"], "100")
        self.assertEqual(out["responses"], "2")
        self.assertIn("CORS_ORIGIN_OUTSIDE_POLICY", summary)
        self.assertNotIn("retired.example.test", str((sarif, summary)))
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "CORS_ORIGIN_OUTSIDE_POLICY")
        self.run_action(
            "examples/retested.json",
            0,
            HH_BASELINE="examples/responses.json",
            **settings,
        )

    def test_recurrence(self):
        out, _, _ = self.run_action(
            "examples/responses.json",
            1,
            HH_CONFIG="examples/cors-policy.json",
            HH_BASELINE="examples/retested.json",
        )
        self.assertEqual(out["regressions"], "1")

    def test_strict_response_input(self):
        data = json.loads(Path("examples/responses.json").read_text())
        for bad in [
            dict(data, headers={}),
            dict(data, reports=[]),
            dict(data, site="https://u@host"),
        ]:
            with self.assertRaises(ValueError):
                evaluate(json.dumps(bad), 0)
        data["responses"][0]["headers"]["Cookie"] = "fixture_only"
        with self.assertRaises(ValueError):
            evaluate(json.dumps(data), 0)

    def test_reject_incomplete_batches_on_both_sides(self):
        from check import review
        from headerhound.policy import Policy

        row = json.loads(Path("examples/current.json").read_text())
        complete = json.dumps({"reports": [row]})
        for errors in [[{"error": "fixture_only"}], None, "invalid"]:
            partial = json.dumps({"reports": [row], "errors": errors})
            for args in [(partial, complete), (complete, partial)]:
                with self.assertRaises(ValueError):
                    review(*args, Policy({}, ()))

    def test_saved_transport_without_network_or_hostnames_in_sarif(self):
        from unittest.mock import patch

        from check import review
        from headerhound.policy import Policy
        from headerhound.sarif import sarif

        row = json.loads(Path("examples/current.json").read_text())
        row["transport"] = {
            "tls": {"available": True, "verified": True, "protocol": "TLSv1.1"},
            "chain": [
                {"url": "https://first.example.test/", "status_code": 301, "headers": {}},
                {"url": row["final_url"], "status_code": 200, "headers": {}},
            ],
        }
        with (
            patch("socket.getaddrinfo", side_effect=AssertionError),
            patch("socket.socket.connect", side_effect=AssertionError),
        ):
            reviews = review(json.dumps(row), None, Policy({}, ()))
            doc = sarif(reviews, "report.json", 1)
        driver = doc["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["version"], "0.5.0")
        props = {r["id"]: r["properties"] for r in driver["rules"]}
        self.assertIn("REDIRECT_CROSS_ORIGIN", props)
        self.assertEqual(props["TLS_PROTOCOL_WEAK"]["cwe"], "CWE-326")
        self.assertIn("owasp", props["TLS_PROTOCOL_WEAK"])
        self.assertIn("confidence", props["TLS_PROTOCOL_WEAK"])
        self.assertNotIn("example.test", json.dumps(doc))

    def test_stricter_header_rules(self):
        headers = json.loads(Path("example.json").read_text())["headers"]
        cases = [
            ("Strict-Transport-Security", "max-age=31536000; max-age=7", "HSTS_DISABLED"),
            ("Referrer-Policy", "no-referrer, unsafe-url", "REFERRER_POLICY_WEAK"),
            (
                "Set-Cookie",
                "id=fixture_only; Domain=snapshot.invalid; Secure",
                "COOKIE_BROAD_DOMAIN",
            ),
        ]
        for name, value, rule in cases:
            with self.subTest(header=name):
                raw = json.dumps({"headers": {**headers, name: value}})
                _, lines, _ = evaluate(raw, 0)
                self.assertIn(rule, str(lines))
                self.assertNotIn("fixture_only", str(lines))
