"""Assess sanitized snapshots and saved HeaderHound CLI observations offline."""

import json
import re
from collections import Counter

from headerhound.analyzer import assess
from headerhound.models import Severity
from headerhound.policy import Policy
from headerhound.reports import _restore, _unique
from headerhound.responses import parse_responses
from headerhound.safety import MAX_ROUTES


def snapshot(data):
    if not isinstance(data, dict) or not isinstance(data.get("headers"), dict):
        raise ValueError
    headers = {}
    cookies = []
    seen = set()
    for key, value in data["headers"].items():
        key = key.lower()
        if key in seen or not re.fullmatch("[a-z0-9-]+", key):
            raise ValueError
        seen.add(key)
        if key == "set-cookie":
            cookies = value if isinstance(value, list) else [value]
        else:
            headers[key] = value
    if len(cookies) > 256 or not all(
        isinstance(v, str) and len(v) <= 16384 and "\r" not in v and "\n" not in v
        for v in [*cookies, *headers.values()]
    ):
        raise ValueError
    scheme = data.get("scheme", "https")
    status = data.get("status", 200)
    if scheme not in ("http", "https") or type(status) is not int or not 100 <= status <= 599:
        raise ValueError
    url = scheme + "://snapshot.invalid/"
    return assess(
        target=url,
        final_url=url,
        status_code=status,
        headers=headers,
        redirects=(),
        cookies=tuple(cookies),
    )


def observations(raw):
    data = json.loads(raw, object_pairs_hook=_unique)
    if not isinstance(data, dict):
        raise ValueError
    # CLI batches may contain successful observations alongside failed routes.
    # An incomplete report must never be accepted as a passing CI baseline.
    if "errors" in data and data["errors"] != []:
        raise ValueError
    if "responses" in data or "format" in data:
        results = parse_responses(data)
    elif "reports" in data:
        items = data["reports"]
        if not isinstance(items, list) or not 1 <= len(items) <= MAX_ROUTES or "headers" in data:
            raise ValueError
        results = [_restore(item) for item in items]
    elif {"target", "final_url", "status_code", "metadata"} & data.keys():
        results = [_restore(data)]
    else:
        results = [snapshot(data)]
    by_url = {r.target: r for r in results}
    if len(by_url) != len(results):
        raise ValueError
    return by_url


def review(raw, baseline, policy):
    current = observations(raw)
    previous = observations(baseline) if baseline is not None else {}
    if previous and current.keys() != previous.keys():
        raise ValueError
    return [policy.review(item, previous.get(target)) for target, item in current.items()]


def summarize(reviews, threshold, fail_on=""):
    if not 0 <= threshold <= 100 or not float(threshold).is_integer():
        raise ValueError
    ranks = list(Severity)
    if fail_on not in ("", "low", "medium", "high"):
        raise ValueError
    worst = min((r.report for r in reviews), key=lambda r: r.score)
    findings = [f for r in reviews for f in r.report.findings]
    changes = [f for r in reviews for f in r.regressions]
    counts = Counter(f.code for f in findings)
    regressions = Counter(f.code for f in changes)
    excluded = sum(len(r.ignored) for r in reviews)
    summary = [
        f"### HeaderHound · {worst.score}/100 ({worst.grade})",
        f"Minimum score {int(threshold)} · Responses {len(reviews)} · Regressions {len(changes)} · Applied exceptions {excluded}",
        "",
        "| Rule | Count | Regressions |",
        "|---|---:|---:|",
    ]
    for key in sorted(counts.keys() | regressions.keys()):
        if not re.fullmatch("[A-Z0-9_]+", key):
            raise ValueError
        summary.append(f"| {key} | {counts[key]} | {regressions[key]} |")
    passed = (
        worst.score >= threshold
        and not changes
        and not any(
            fail_on and ranks.index(f.severity) >= ranks.index(Severity(fail_on)) for f in findings
        )
    )
    outputs = {
        "score": worst.score,
        "grade": worst.grade,
        "findings": len(findings),
        "regressions": len(changes),
        "responses": len(reviews),
    }
    return outputs, summary, passed


def evaluate(raw, threshold):
    return summarize(review(raw, None, Policy({}, ())), threshold)
