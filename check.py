"""Review one local HTTP response with the upstream passive analyzer."""
import json
import re
from collections import Counter
from headerhound.analyzer import assess


def evaluate(raw, threshold):
    data = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(data.get("headers"), dict):
        raise ValueError
    headers = {}
    cookies = []
    for key, value in data["headers"].items():
        key = key.lower()
        if key in headers or not re.fullmatch("[a-z0-9-]+", key):
            raise ValueError
        if key == "set-cookie":
            if cookies:
                raise ValueError
            cookies = value if isinstance(value, list) else [value]
        else:
            headers[key] = value
    if not all(isinstance(v, str) and len(v) <= 16384 and "\r" not in v and "\n" not in v
               for v in [*cookies, *headers.values()]):
        raise ValueError
    scheme = data.get("scheme", "https")
    status = data.get("status", 200)
    if scheme not in ("http", "https") or type(status) is not int or not 100 <= status <= 599:
        raise ValueError
    url = scheme + "://snapshot.invalid/"
    result = assess(target=url, final_url=url, status_code=status, headers=headers,
                    redirects=(), cookies=tuple(cookies))
    if not 0 <= threshold <= 100 or not threshold.is_integer():
        raise ValueError
    counts = Counter(item.code for item in result.findings)
    summary = [f"### HeaderHound · {result.score}/100 ({result.grade})",
               f"Minimum score {int(threshold)}", "", "| Rule | Count |", "|---|---:|"]
    for key, count in sorted(counts.items()):
        if not re.fullmatch("[A-Z0-9_]+", key):
            raise ValueError
        summary.append(f"| {key} | {count} |")
    return {"score": result.score, "grade": result.grade, "findings": len(result.findings)}, summary, result.score >= threshold
