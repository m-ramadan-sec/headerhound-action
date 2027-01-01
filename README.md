# <img src="assets/badge.png" width="40" alt=""> HeaderHound Snapshot Audit

[HeaderHound website](https://headerhound.moramadan.com/) · [العربية](https://headerhound.moramadan.com/ar/) · [Marketplace](https://github.com/marketplace/actions/headerhound-snapshot-audit) · [Action release](https://github.com/m-ramadan-sec/headerhound-action/releases/tag/v1.3.0) · [Example snapshot](example.json)

[![Offline tests](https://github.com/m-ramadan-sec/headerhound-action/actions/workflows/test.yml/badge.svg)](https://github.com/m-ramadan-sec/headerhound-action/actions/workflows/test.yml)

Check a saved HTTP response against HeaderHound rules and enforce a minimum score offline. Use a sanitized fixture from your own integration tests to catch changes to CSP, HSTS, cookie flags and other browser security controls before deployment.

Supply a snapshot with `scheme`, `status` and `headers`, or a sanitized JSON report from [HeaderHound 0.5.0](https://pypi.org/project/headerhound/0.5.0/). The Action evaluates stored observations offline. It never visits URLs in your report.

## What changed in 1.3.0

- Compare saved response bundles, including baselines saved by HeaderHound 0.5.0. Reports with failed routes are rejected as incomplete, even if every recorded score passes.
- Reassess TLS, redirect and CORS preflight observations when present in a saved CLI report. A snapshot alone cannot establish connection behavior.
- Review duplicate HSTS directives, Referrer-Policy fallback lists and cookie domain scope. These checks may change an existing score.
- Export SARIF rules with CWE, OWASP and confidence labels. Treat them as pointers for review. Redirect findings omit hostnames from SARIF messages.

## Retest a CORS policy offline

Only review evidence you own or have explicit permission to assess. Respect the agreed scope and applicable law. Keep real assessment evidence private.

After checkout, run this step against your own sanitized [response bundle](examples/retested.json) and [reviewed policy](examples/cors-policy.json). The sample compares two HTTPS routes with the [previous observations](examples/responses.json). The action never sends requests to the recorded site.

```yaml
- uses: m-ramadan-sec/headerhound-action@v1.3.0
  with:
    report: examples/retested.json
    baseline: examples/responses.json
    config: examples/cors-policy.json
    fail-on: high
```

The sample passes. Swapping the two files reintroduces a retired origin on one route. The action fails with `CORS_ORIGIN_OUTSIDE_POLICY` even though both scores remain 100. The rule adds no score deduction. Use `fail-on: high` to enforce it without a baseline.

Use the [CLI helper](https://github.com/m-ramadan-sec/headerhound/tree/v0.5.0#review-saved-routes-and-enforce-a-cors-policy) to select supported headers from existing application tests. Supply up to 32 unique 2xx paths on one HTTPS site. The separate `cors_allowed_origins` list matches exact HTTPS origins. An empty list permits no origin value. Missing headers provide no evidence of a grant. Only recorded responses are covered.

## Try it

Save the following synthetic example as `report.json` at the root of your repository, then add this workflow under `.github/workflows/`.

```json
{
  "scheme": "https",
  "status": 200,
  "headers": {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp"
  }
}
```

```yaml
name: HeaderHound Snapshot Audit
on: [workflow_dispatch]
permissions:
  contents: read
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
        with:
          persist-credentials: false
      - uses: m-ramadan-sec/headerhound-action@v1.3.0
        id: review
        with:
          report: report.json
          min-score: '80'
```

## Compare reports

After checkout, use the step below with your own reviewed JSON files. For a reproducible example, copy the [three synthetic inputs](examples) into the same paths in a test repository. Both example reports score 100, but the current HSTS lifetime is shorter. The step should fail with one regression. Swap the report and baseline to see a passing run.

```yaml
- uses: m-ramadan-sec/headerhound-action@v1.3.0
  id: review
  with:
    report: examples/current.json
    baseline: examples/baseline.json
    config: examples/policy.json
    fail-on: high
    sarif-source: examples/current.json
```

- `baseline` enables a separate regression gate. Use the same format, URL set and CORS sampling mode for both inputs. Short snapshots use a placeholder URL, so compare the same scheme.
- `config` accepts a [HeaderHound policy](examples/policy.json) up to 64 KiB. Use a trusted file. Exceptions require a rule ID, reason and expiry date and stop applying at midnight UTC on that date. An optional target scopes an exception to one URL.
- `fail-on` fails on active findings at or above `low`, `medium` or `high`. Changing severity alone does not waive a regression or remove score deductions.
- `sarif-source` must point to an existing repository-relative file in your checkout. All results point to line 1. The Action writes SARIF 2.1.0 to a unique temporary file before enforcing the gate. It does not publish results. To upload real findings, give a trusted job `security-events: write` and run a separate step after the review.

```yaml
- uses: github/codeql-action/upload-sarif@v4
  if: ${{ !cancelled() && steps.review.outputs.sarif != '' }}
  with:
    sarif_file: ${{ steps.review.outputs.sarif }}
    category: headerhound
```

## Policy

- `report` is required. Supply workspace-relative JSON files up to 1 MiB each for report and baseline. A CLI batch may contain up to 32 responses.
- `min-score` defaults to 80. Use an integer from 0 to 100. A score below the threshold fails the step. The example scores 100.
- View the job summary or read `${{ steps.review.outputs.score }}` in later steps. Outputs are set before a policy failure. Invalid input fails separately.
- Use Linux with Bash and Python 3.10+. The action requires no token, network calls or pip packages. Pin a full commit SHA for reproducible workflows.

| Output | Meaning |
|---|---|
| `score` | Lowest response score out of 100 |
| `grade` | HeaderHound letter grade |
| `findings` | Total active findings, including informational checks |
| `responses` | Responses evaluated |
| `regressions` | Regression count across all responses |
| `sarif` | Temporary SARIF path when enabled |

## Privacy and scope

For a short snapshot, supply one header mapping. Use synthetic values for Set-Cookie, optionally as an array. Scheme defaults to HTTPS and status to 200. The short snapshot uses a placeholder origin and no redirects, so domain scope and transport findings have limited context. Only rule identifiers and counts appear alongside the score and grade. The score is a prioritization aid. Do not commit signed URLs, private hostnames, real cookies, tokens or other secrets. Your workflow and its checkout still have access to any file you supply.

The Action bundles the offline rules from [HeaderHound 0.5.0](https://github.com/m-ramadan-sec/headerhound/tree/v0.5.0/src/headerhound) with local URL parsing, a 32-response limit and additional SARIF redaction. Their [upstream MIT license](headerhound/LICENSE) is included. No network client is bundled.

Run `python3 -B -m unittest -v` locally. [MIT license](LICENSE) · [Security](SECURITY.md)

Maintained by [Mohamed Ramadan](https://www.moramadan.com/) ([m-ramadan-sec](https://github.com/m-ramadan-sec)).
