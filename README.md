# Vulnerability Scan Report Lab

**Author:** Ayomide Titus Alonge — Ibadan, Nigeria
**Label:** Lab project (portfolio Lab #6, cybersecurity / vulnerability assessment). Built and run only against local fixture targets I own. Not client work, and not presented as such.

A lightweight defensive web security scanner in Node.js (built-ins only, **zero dependencies**) that checks a target I own, triages what it finds by severity, and produces a JSON + Markdown report a non-technical owner can act on.

## The problem

Small teams ship websites with the same preventable misconfigurations: missing security headers, exposed `.env`/`.git`, session cookies without flags, wildcard CORS, open redirects. Full scanners (Nessus, ZAP, Burp) are powerful but heavy, and their raw output overwhelms owners. I wanted to understand — by building one — how assessment tooling decides what to flag, how severity is assigned, and where false positives come from.

## Scope & authorisation rules (enforced in code)

- **Localhost only by default.** The scanner refuses any non-localhost target.
- Scanning a public URL requires **both** `--i-own-this-target` **and** `--confirm-hostname <exact-hostname>` typed in the command/config.
- **Only scan systems you own or have written permission to test.** No exceptions.
- **Benign probes only:** header/cookie inspection, status-code checks on well-known paths, a harmless reflected marker string (no script payload), an open-redirect probe to a `.invalid` domain, a CORS Origin probe. No exploitation, no credential attacks, no fuzzing.

## Architecture

```
src/scanner.js    scope guard, HTTP/TLS probes, check catalogue, severity triage, report renderer
src/fixtures.js   two local targets: deliberately misconfigured vs hardened
src/cli.js        CLI entry point (exit 2 if critical/high findings, 1 on refusal/error)
test/             node:test suite (31 tests) — fixtures scanned live on localhost
REPORT.md         sample report from scanning the misconfigured fixture (labelled local lab target)
report.json       same scan, machine-readable
```

Design choices worth explaining in an interview:

- **Two fixtures, opposite postures.** The misconfigured server must be flagged; the hardened server must pass clean. That pair is the false-positive discipline test — a scanner that flags everything is useless.
- **Evidence + remediation on every finding**, plus CWE ids, so findings map to recognised weakness classes.
- **Severity is triage, not theatre.** Exposed `.env` is high; banner disclosure is low; robots.txt is info. The report says why.
- **Pure evaluators** for TLS/mixed-content/robots parsing, so those checks are unit-tested with mocked data instead of needing a public HTTPS target.

## Check catalogue

| ID | Check | Typical severity | CWE |
|---|---|---|---|
| HDR-CSP | Missing Content-Security-Policy | medium | CWE-693 |
| HDR-HSTS | Missing Strict-Transport-Security (HTTPS) | medium | CWE-319 |
| HDR-XCTO | Missing X-Content-Type-Options: nosniff | low | CWE-693 |
| HDR-FRAME | No clickjacking protection (XFO / frame-ancestors) | medium | CWE-1021 |
| HDR-REFERRER | Missing Referrer-Policy | low | CWE-200 |
| COOKIE-FLAGS | Cookie missing HttpOnly / Secure / SameSite | medium | CWE-614 |
| TLS-VERSION | Weak TLS negotiated (≤1.1) | high | CWE-326 |
| TLS-CERT-EXPIRY | Certificate expired / expiring ≤30 days | high / medium | CWE-298 |
| PATH-EXPOSURE | `/.git/HEAD`, `/.env` readable; `/admin` unauthenticated 200 | high / high / low | CWE-538 |
| REFLECTED-INPUT | Harmless marker reflected unescaped (possible XSS) | medium | CWE-79 |
| OPEN-REDIRECT | Redirect parameter sends users to external URL | medium | CWE-601 |
| CORS-WILDCARD-CREDS | Wildcard/reflected CORS origin with credentials | high / critical | CWE-942 |
| BANNER-DISCLOSURE | Server version / X-Powered-By disclosure | low | CWE-200 |
| HTTP-TRACE | TRACE method enabled | low | CWE-693 |
| MIXED-CONTENT | HTTP subresources on HTTPS page | medium | CWE-319 |
| ROBOTS-SENSITIVE | robots.txt advertises admin/backup paths | info | CWE-200 |

## Sample result (actual run, local lab fixture)

Scanning the deliberately misconfigured fixture produced **14 findings: 0 critical, 3 high, 5 medium, 5 low, 1 info** (full report: [`REPORT.md`](REPORT.md)). The hardened fixture produced **0 findings**. Reproduce both:

```bash
npm test                                   # 31 tests, all passing at time of writing
node src/cli.js --fixture misconfigured --out REPORT.md --json report.json
node src/cli.js --fixture hardened
```

## How to run against a target you own

```bash
# Local app (allowed by default)
node src/cli.js http://127.0.0.1:3000/ --out report.md --json report.json

# A public site you own / have written permission for (both confirmations required)
node src/cli.js https://your-site.example \
  --i-own-this-target --confirm-hostname your-site.example \
  --out report.md --json report.json
```

Exit codes: `0` no critical/high findings · `2` critical/high present (CI-friendly) · `1` refusal/error.

## False-positive discipline

The report includes a false-positive notes section because triage is the job:

- Reflected marker ⇒ missing encoding, **not** proven XSS — confirm context manually.
- `/admin` 200 may be a login page doing its job — flagged low for verification.
- CORS `*` + credentials is browser-rejected; the risk is the broken logic behind it.
- Header findings are defence-in-depth gaps, not evidence of compromise.

## Limitations (honest)

- **Not a replacement for OWASP ZAP, Burp Suite or Nessus.** No CVE database, no payload library, no real exploitation.
- No authenticated crawling, no JavaScript rendering, single-page + well-known-path probing only.
- TLS checks read negotiated protocol + certificate expiry; no cipher-suite grading.
- Findings are triage leads for a human analyst, not proof of exploitability.

## Production next steps

Authenticated scan profiles with session handling; sitemap/crawl discovery with rate limiting; SARIF output for CI; baseline/diff mode (only new findings fail the build); scheduled re-scans with trend reporting; cipher-suite and TLS configuration grading; plugin checks per stack (WordPress, Laravel, etc.).

## Interview talking points

- Why the scope guard is in code, not just documentation — and why typed hostname confirmation beats a single flag.
- How I calibrated severity so owners fix `.env` exposure before banner disclosure.
- Why a hardened fixture that must score zero is as important as a vulnerable one that must be flagged.
- Where this tool stops and ZAP/Burp/Nessus begin — and how I'd use them together.
- What the reflected-marker check can and cannot claim about XSS.
