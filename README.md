# <img src="assets/badge.png" width="40" alt=""> HeaderHound Snapshot Audit

[HeaderHound website](https://headerhound.moramadan.com/) · [العربية](https://headerhound.moramadan.com/ar.html) · [Marketplace](https://github.com/marketplace/actions/headerhound-snapshot-audit) · [Action release](https://github.com/m-ramadan-sec/headerhound-action/releases/tag/v1.0.1) · [Example snapshot](example.json)

[![Offline tests](https://github.com/m-ramadan-sec/headerhound-action/actions/workflows/test.yml/badge.svg)](https://github.com/m-ramadan-sec/headerhound-action/actions/workflows/test.yml)

Check a saved HTTP response against HeaderHound rules and enforce a minimum score offline. Use a sanitized fixture from your own integration tests to catch changes to CSP, HSTS, cookie flags and other browser security controls before deployment.

Use a response snapshot containing `scheme`, `status` and `headers`. The HeaderHound CLI exports analysis results, which cannot be used as the input snapshot.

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
      - uses: m-ramadan-sec/headerhound-action@v1.0.1
        id: review
        with:
          report: report.json
          min-score: '80'
```

## Policy

- `report` is required. Supply a workspace-relative JSON file up to 1 MiB.
- `min-score` defaults to 80. Use an integer from 0 to 100. A score below the threshold fails the step. The example scores 100.
- View the job summary or read `${{ steps.review.outputs.score }}` in later steps. Outputs are set before a policy failure. Invalid input fails separately.
- Use Linux with Bash and Python 3.10+. The action requires no token, network calls or pip packages. Pin a full commit SHA for reproducible workflows.

| Output | Meaning |
|---|---|
| `score` | Security score out of 100 |
| `grade` | HeaderHound letter grade |
| `findings` | Count of findings |

## Privacy and scope

Supply one header mapping. Use synthetic values for Set-Cookie, optionally as an array. Scheme defaults to HTTPS and status to 200. The analyzer uses a placeholder origin and no redirects, so domain scope and transport findings have limited context. Only rule identifiers and counts appear alongside the score and grade. The score is a prioritization aid. Do not commit signed URLs, private hostnames, real cookies, tokens or other secrets. Your workflow and its checkout still have access to any file you supply.

The packaged [HeaderHound 0.2.0](https://github.com/m-ramadan-sec/headerhound/tree/a22eed088d7e39a221f311cc1967dda067c2607a/src/headerhound) analyzer, models and package initializer are unmodified. Their [upstream MIT license](headerhound/LICENSE) is included. No network client is bundled.

Run `python3 -B -m unittest -v` locally. [MIT license](LICENSE) · [Security](SECURITY.md)

Maintained by [Mohamed Ramadan](https://www.moramadan.com/) ([m-ramadan-sec](https://github.com/m-ramadan-sec)).
