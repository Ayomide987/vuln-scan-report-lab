# Vulnerability Scan Report

> **Local lab target** — deliberately misconfigured fixture server on localhost, built for this portfolio lab. Not a real system.

## Executive summary

Scanned http://127.0.0.1:37163/ and found **14 finding(s)**: 0 critical, 3 high, 5 medium, 5 low, 1 info. Fix critical/high first, then re-scan to verify.

## Scan metadata

- Target: http://127.0.0.1:37163/
- Scanned at: 2026-12-23T11:52:40.143Z
- Duration: 36 ms
- Check groups run (10): security-headers, cookie-flags, banner-disclosure, cors, sensitive-paths, reflected-input, open-redirect, http-methods, mixed-content, robots-txt
- Skipped: hsts (target is http); tls (target is http)
- Authorisation: localhost lab target, or explicit --i-own-this-target confirmation. Only scan systems you own or have written permission to test.

## Findings (sorted by severity)

| # | Severity | ID | CWE | Finding |
|---|---|---|---|---|
| 1 | high | CORS-WILDCARD-CREDS | CWE-942 | CORS wildcard origin with credentials |
| 2 | high | PATH-EXPOSURE | CWE-538 | Exposed .git directory |
| 3 | high | PATH-EXPOSURE | CWE-538 | Exposed .env file |
| 4 | medium | COOKIE-FLAGS | CWE-614 | Cookie "session" missing flags: HttpOnly, SameSite |
| 5 | medium | HDR-CSP | CWE-693 | Missing Content-Security-Policy |
| 6 | medium | HDR-FRAME | CWE-1021 | No clickjacking protection |
| 7 | medium | OPEN-REDIRECT | CWE-601 | Open redirect via parameter |
| 8 | medium | REFLECTED-INPUT | CWE-79 | User input reflected without encoding (possible XSS) |
| 9 | low | BANNER-DISCLOSURE | CWE-200 | Server technology/version disclosure |
| 10 | low | HDR-REFERRER | CWE-200 | Missing Referrer-Policy |
| 11 | low | HDR-XCTO | CWE-693 | Missing X-Content-Type-Options: nosniff |
| 12 | low | HTTP-TRACE | CWE-693 | HTTP TRACE method enabled |
| 13 | low | PATH-EXPOSURE | CWE-538 | Admin path reachable without authentication challenge |
| 14 | info | ROBOTS-SENSITIVE | CWE-200 | robots.txt advertises sensitive paths |

### 1. [HIGH] CORS wildcard origin with credentials (CORS-WILDCARD-CREDS, CWE-942)

Access-Control-Allow-Origin: * combined with Allow-Credentials: true is a dangerous misconfiguration signal (browsers reject the combination, but it indicates broken CORS logic that often also reflects arbitrary origins).

- **Evidence:** Origin probe -> Access-Control-Allow-Origin: * ; Access-Control-Allow-Credentials: true
- **Remediation:** Allowlist exact trusted origins; never combine wildcard with credentials.

### 2. [HIGH] Exposed .git directory (PATH-EXPOSURE, CWE-538)

Sensitive file is publicly readable. Treat any secrets inside as compromised and rotate them.

- **Evidence:** GET /.git/HEAD -> 200 (21 bytes, content signature matched)
- **Remediation:** Block dotfiles at the web server, remove from web root, rotate exposed secrets.

### 3. [HIGH] Exposed .env file (PATH-EXPOSURE, CWE-538)

Sensitive file is publicly readable. Treat any secrets inside as compromised and rotate them.

- **Evidence:** GET /.env -> 200 (34 bytes, content signature matched)
- **Remediation:** Block dotfiles at the web server, remove from web root, rotate exposed secrets.

### 4. [MEDIUM] Cookie "session" missing flags: HttpOnly, SameSite (COOKIE-FLAGS, CWE-614)

Session cookies without HttpOnly are readable by injected script; without Secure/SameSite they travel further than intended.

- **Evidence:** Set-Cookie: session=lab-session-value; Path=/
- **Remediation:** Set session cookies with HttpOnly; Secure; SameSite=Lax (or Strict where possible).

### 5. [MEDIUM] Missing Content-Security-Policy (HDR-CSP, CWE-693)

No CSP header: the browser has no policy restricting script/resource origins, weakening XSS defence-in-depth.

- **Evidence:** Content-Security-Policy header absent on http://127.0.0.1:37163/
- **Remediation:** Add a restrictive CSP, e.g. default-src 'self'; object-src 'none'; base-uri 'self', tuned per app.

### 6. [MEDIUM] No clickjacking protection (HDR-FRAME, CWE-1021)

Page can be framed by other origins (no X-Frame-Options, no CSP frame-ancestors).

- **Evidence:** X-Frame-Options absent and CSP has no frame-ancestors directive.
- **Remediation:** Add Content-Security-Policy: frame-ancestors 'none' (or 'self') and/or X-Frame-Options: DENY.

### 7. [MEDIUM] Open redirect via parameter (OPEN-REDIRECT, CWE-601)

The app redirects to an attacker-supplied external URL — useful for phishing with a trusted domain.

- **Evidence:** GET /redirect?next=https%3A%2F%2Fredirect-probe.example.invalid%2Flanding -> 302 Location: https://redirect-probe.example.invalid/landing
- **Remediation:** Allowlist relative paths only for redirect parameters; reject absolute/external URLs.

### 8. [MEDIUM] User input reflected without encoding (possible XSS) (REFLECTED-INPUT, CWE-79)

A harmless marker containing <>"' was reflected unescaped. This indicates missing output encoding; confirm manually in a browser context before calling it XSS.

- **Evidence:** GET /search?q=vulnlab-marker%3C%3E%22'-7f3a9 reflected marker verbatim.
- **Remediation:** Contextually encode all reflected input (HTML-escape at minimum); add CSP as defence-in-depth.

### 9. [LOW] Server technology/version disclosure (BANNER-DISCLOSURE, CWE-200)

Version banners help attackers fingerprint known-vulnerable components. Low risk alone; useful triage signal.

- **Evidence:** Server: Apache/2.4.49 (Unix) ; X-Powered-By: Express
- **Remediation:** Remove X-Powered-By and strip version numbers from Server headers.

### 10. [LOW] Missing Referrer-Policy (HDR-REFERRER, CWE-200)

Full URLs (possibly containing tokens/ids) may leak to third parties via the Referer header.

- **Evidence:** Referrer-Policy header absent.
- **Remediation:** Add Referrer-Policy: strict-origin-when-cross-origin or no-referrer.

### 11. [LOW] Missing X-Content-Type-Options: nosniff (HDR-XCTO, CWE-693)

Browsers may MIME-sniff responses into executable content types.

- **Evidence:** X-Content-Type-Options: (absent)
- **Remediation:** Add X-Content-Type-Options: nosniff to all responses.

### 12. [LOW] HTTP TRACE method enabled (HTTP-TRACE, CWE-693)

TRACE can aid cross-site tracing attacks in legacy contexts; no reason to enable it.

- **Evidence:** TRACE / -> 200
- **Remediation:** Disable TRACE (and other unused methods) at the server/proxy.

### 13. [LOW] Admin path reachable without authentication challenge (PATH-EXPOSURE, CWE-538)

Admin interface answers unauthenticated requests with 200. Confirm it enforces strong auth + MFA; exposure alone is not a breach.

- **Evidence:** GET /admin -> 200 (45 bytes, content signature matched)
- **Remediation:** Require authentication + MFA; consider IP allowlisting / SSO for admin surfaces.

### 14. [INFO] robots.txt advertises sensitive paths (ROBOTS-SENSITIVE, CWE-200)

robots.txt is public and not an access control. Listing admin/backup paths tells attackers where to look.

- **Evidence:** Disallow entries: /admin, /backup
- **Remediation:** Remove sensitive paths from robots.txt; protect them with real authentication.

## False-positive notes

- **Reflected input** proves missing encoding of a harmless marker, not exploitable XSS. Confirm the reflection context (HTML body vs attribute vs JS) manually before escalating.
- **/admin returning 200** may be a login page doing its job. It is flagged low/info for triage: verify auth, MFA and rate limiting rather than assuming exposure.
- **Banner disclosure** is low severity on its own; it matters when the version maps to a known CVE.
- **CORS wildcard + credentials** is rejected by browsers as a combination; the real risk is the broken logic behind it (often origin reflection). Verify with an Origin probe.
- **robots.txt** entries are information disclosure only. The paths still need real access control.
- Header findings are defence-in-depth. Missing CSP/HSTS does not mean the app is already compromised.

## Limitations

Lightweight lab scanner: no authenticated crawling, no JavaScript rendering, no real exploitation, no CVE database. Not a replacement for OWASP ZAP, Burp Suite or Nessus. Findings are triage leads for a human analyst.
