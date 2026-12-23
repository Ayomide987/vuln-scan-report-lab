'use strict';
/**
 * Lightweight defensive web security scanner (lab).
 * Benign detection probes only. Localhost targets allowed by default;
 * any other target requires explicit ownership confirmation (see assertScope).
 */
const http = require('node:http');
const https = require('node:https');
const tls = require('node:tls');

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);
const REFLECTION_MARKER = 'vulnlab-marker<>"\'-7f3a9';
const REDIRECT_PROBE = 'https://redirect-probe.example.invalid/landing';
const SENSITIVE_PATHS = [
  { path: '/.git/HEAD', severity: 'high', label: 'Exposed .git directory' },
  { path: '/.env', severity: 'high', label: 'Exposed .env file' },
  { path: '/admin', severity: 'low', label: 'Admin path reachable without authentication challenge' },
];

function assertScope(rawUrl, opts = {}) {
  let url;
  try { url = new URL(rawUrl); } catch { throw new Error(`Invalid target URL: ${rawUrl}`); }
  if (!['http:', 'https:'].includes(url.protocol)) throw new Error('Only http/https targets are supported.');
  if (LOCAL_HOSTS.has(url.hostname)) return url;
  if (!opts.iOwnThisTarget) {
    throw new Error(
      `Refusing to scan non-localhost target "${url.hostname}". ` +
      'Only scan systems you own or have written permission to test. ' +
      'If that is the case, re-run with --i-own-this-target and --confirm-hostname ' + url.hostname
    );
  }
  if (opts.confirmHostname !== url.hostname) {
    throw new Error(
      `Hostname confirmation mismatch: type the exact hostname with --confirm-hostname ${url.hostname} to confirm authorisation.`
    );
  }
  return url;
}

function request(url, { method = 'GET', headers = {}, timeoutMs = 5000 } = {}) {
  return new Promise((resolve, reject) => {
    const lib = url.protocol === 'https:' ? https : http;
    const req = lib.request(url, { method, headers, rejectUnauthorized: false, timeout: timeoutMs }, (res) => {
      const chunks = [];
      res.on('data', (c) => { if (Buffer.concat(chunks).length < 512 * 1024) chunks.push(c); });
      res.on('end', () => resolve({
        status: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      }));
    });
    req.on('timeout', () => req.destroy(new Error('request timed out')));
    req.on('error', reject);
    req.end();
  });
}

function finding(id, severity, cwe, title, description, evidence, remediation) {
  return { id, severity, cwe, title, description, evidence, remediation };
}

/* ---------- pure evaluators (unit-testable, TLS mocked here) ---------- */

function evaluateTls({ protocol, validTo, now = new Date() } = {}) {
  const out = [];
  const weak = ['TLSv1', 'TLSv1.1', 'SSLv3', 'SSLv2'];
  if (protocol && weak.includes(protocol)) {
    out.push(finding('TLS-VERSION', 'high', 'CWE-326', `Weak TLS protocol negotiated (${protocol})`,
      'The server negotiated an obsolete TLS version with known weaknesses.',
      `Negotiated protocol: ${protocol}`,
      'Disable TLS 1.0/1.1 and SSL; require TLS 1.2+ (prefer 1.3).'));
  }
  if (validTo) {
    const expiry = new Date(validTo);
    const days = Math.floor((expiry - now) / 86400000);
    if (days < 0) {
      out.push(finding('TLS-CERT-EXPIRY', 'high', 'CWE-298', 'TLS certificate expired',
        'An expired certificate breaks trust and trains users to click through warnings.',
        `Certificate expired ${-days} day(s) ago (${expiry.toISOString()}).`,
        'Renew the certificate and automate renewal (e.g. ACME) with expiry alerting.'));
    } else if (days <= 30) {
      out.push(finding('TLS-CERT-EXPIRY', 'medium', 'CWE-298', 'TLS certificate expiring soon',
        'Certificate expires within 30 days; expiry causes outages and trust warnings.',
        `Certificate expires in ${days} day(s) (${expiry.toISOString()}).`,
        'Renew now and automate renewal with alerting at 30/14/7 days.'));
    }
  }
  return out;
}

function checkMixedContent(body, protocol) {
  if (protocol !== 'https:') return [];
  const matches = [...String(body).matchAll(/(?:src|href)\s*=\s*["']http:\/\/[^"']+/gi)].map((m) => m[0]);
  if (!matches.length) return [];
  return [finding('MIXED-CONTENT', 'medium', 'CWE-319', 'Mixed content on HTTPS page',
    'HTTPS page loads subresources over plain HTTP, which can be intercepted or modified in transit.',
    `HTTP subresource(s): ${matches.slice(0, 3).join(' ; ')}`,
    'Serve all subresources over HTTPS; add upgrade-insecure-requests to CSP as a safety net.')];
}

function parseRobotsSensitive(body) {
  const hits = [];
  for (const line of String(body).split(/\r?\n/)) {
    const m = line.match(/^\s*Disallow:\s*(\S+)/i);
    if (m && /(admin|backup|config|\.env|private|internal|staging)/i.test(m[1])) hits.push(m[1]);
  }
  return hits;
}

/* ---------- main scan ---------- */

async function scan(rawUrl, opts = {}) {
  const started = Date.now();
  const base = assertScope(rawUrl, opts);
  const findings = [];
  const checksRun = [];
  const skipped = [];
  const run = (name) => checksRun.push(name);
  const at = (p) => new URL(p, base);

  const home = await request(base);

  // Security headers
  run('security-headers');
  const h = home.headers;
  const csp = h['content-security-policy'];
  if (!csp) findings.push(finding('HDR-CSP', 'medium', 'CWE-693', 'Missing Content-Security-Policy',
    'No CSP header: the browser has no policy restricting script/resource origins, weakening XSS defence-in-depth.',
    'Content-Security-Policy header absent on ' + base.href,
    "Add a restrictive CSP, e.g. default-src 'self'; object-src 'none'; base-uri 'self', tuned per app."));
  if (base.protocol === 'https:') {
    run('hsts');
    if (!h['strict-transport-security']) findings.push(finding('HDR-HSTS', 'medium', 'CWE-319', 'Missing Strict-Transport-Security',
      'HTTPS site does not pin browsers to HTTPS, leaving downgrade/SSL-strip attacks open.',
      'Strict-Transport-Security header absent.',
      'Add Strict-Transport-Security: max-age=31536000; includeSubDomains (preload once confident).'));
  } else skipped.push('hsts (target is http)');
  if ((h['x-content-type-options'] || '').toLowerCase() !== 'nosniff') {
    findings.push(finding('HDR-XCTO', 'low', 'CWE-693', 'Missing X-Content-Type-Options: nosniff',
      'Browsers may MIME-sniff responses into executable content types.',
      `X-Content-Type-Options: ${h['x-content-type-options'] || '(absent)'}`,
      'Add X-Content-Type-Options: nosniff to all responses.'));
  }
  const frameOk = h['x-frame-options'] || (csp && /frame-ancestors/i.test(csp));
  if (!frameOk) findings.push(finding('HDR-FRAME', 'medium', 'CWE-1021', 'No clickjacking protection',
    'Page can be framed by other origins (no X-Frame-Options, no CSP frame-ancestors).',
    'X-Frame-Options absent and CSP has no frame-ancestors directive.',
    "Add Content-Security-Policy: frame-ancestors 'none' (or 'self') and/or X-Frame-Options: DENY."));
  if (!h['referrer-policy']) findings.push(finding('HDR-REFERRER', 'low', 'CWE-200', 'Missing Referrer-Policy',
    'Full URLs (possibly containing tokens/ids) may leak to third parties via the Referer header.',
    'Referrer-Policy header absent.',
    'Add Referrer-Policy: strict-origin-when-cross-origin or no-referrer.'));

  // Cookie flags
  run('cookie-flags');
  const cookies = [].concat(h['set-cookie'] || []);
  for (const cookie of cookies) {
    const name = cookie.split('=')[0];
    const missing = [];
    if (!/;\s*HttpOnly/i.test(cookie)) missing.push('HttpOnly');
    if (base.protocol === 'https:' && !/;\s*Secure/i.test(cookie)) missing.push('Secure');
    if (!/;\s*SameSite=/i.test(cookie)) missing.push('SameSite');
    if (missing.length) findings.push(finding('COOKIE-FLAGS', 'medium', 'CWE-614', `Cookie "${name}" missing flags: ${missing.join(', ')}`,
      'Session cookies without HttpOnly are readable by injected script; without Secure/SameSite they travel further than intended.',
      `Set-Cookie: ${cookie}`,
      'Set session cookies with HttpOnly; Secure; SameSite=Lax (or Strict where possible).'));
  }

  // Banner disclosure
  run('banner-disclosure');
  const bannerParts = [];
  if (h.server && /\d/.test(h.server)) bannerParts.push(`Server: ${h.server}`);
  if (h['x-powered-by']) bannerParts.push(`X-Powered-By: ${h['x-powered-by']}`);
  if (bannerParts.length) findings.push(finding('BANNER-DISCLOSURE', 'low', 'CWE-200', 'Server technology/version disclosure',
    'Version banners help attackers fingerprint known-vulnerable components. Low risk alone; useful triage signal.',
    bannerParts.join(' ; '),
    'Remove X-Powered-By and strip version numbers from Server headers.'));

  // CORS wildcard + credentials
  run('cors');
  try {
    const corsRes = await request(base, { headers: { Origin: 'https://cors-probe.example.invalid' } });
    const acao = corsRes.headers['access-control-allow-origin'];
    const acac = (corsRes.headers['access-control-allow-credentials'] || '').toLowerCase() === 'true';
    if (acao === '*' && acac) findings.push(finding('CORS-WILDCARD-CREDS', 'high', 'CWE-942', 'CORS wildcard origin with credentials',
      'Access-Control-Allow-Origin: * combined with Allow-Credentials: true is a dangerous misconfiguration signal (browsers reject the combination, but it indicates broken CORS logic that often also reflects arbitrary origins).',
      `Origin probe -> Access-Control-Allow-Origin: * ; Access-Control-Allow-Credentials: true`,
      'Allowlist exact trusted origins; never combine wildcard with credentials.'));
    else if (acao === 'https://cors-probe.example.invalid' && acac) findings.push(finding('CORS-WILDCARD-CREDS', 'critical', 'CWE-942', 'CORS reflects arbitrary origin with credentials',
      'Any website can read authenticated responses from this origin.',
      'Origin probe was reflected with Access-Control-Allow-Credentials: true.',
      'Allowlist exact trusted origins only.'));
  } catch { skipped.push('cors (probe failed)'); }

  // Sensitive paths / directory exposure (benign status-code probes)
  run('sensitive-paths');
  for (const { path, severity, label } of SENSITIVE_PATHS) {
    try {
      const res = await request(at(path));
      const looksReal = path === '/.git/HEAD' ? /ref:/.test(res.body)
        : path === '/.env' ? /=/.test(res.body)
        : true;
      if (res.status === 200 && looksReal) {
        findings.push(finding('PATH-EXPOSURE', severity, 'CWE-538', label,
          path === '/admin'
            ? 'Admin interface answers unauthenticated requests with 200. Confirm it enforces strong auth + MFA; exposure alone is not a breach.'
            : 'Sensitive file is publicly readable. Treat any secrets inside as compromised and rotate them.',
          `GET ${path} -> 200 (${res.body.length} bytes, content signature matched)`,
          path === '/admin'
            ? 'Require authentication + MFA; consider IP allowlisting / SSO for admin surfaces.'
            : 'Block dotfiles at the web server, remove from web root, rotate exposed secrets.'));
      }
    } catch { /* unreachable path = not exposed */ }
  }

  // Reflected input marker (harmless unique string, no script payload)
  run('reflected-input');
  for (const probePath of [`/search?q=${encodeURIComponent(REFLECTION_MARKER)}`, `/?q=${encodeURIComponent(REFLECTION_MARKER)}`]) {
    try {
      const res = await request(at(probePath));
      if (res.body.includes(REFLECTION_MARKER)) {
        findings.push(finding('REFLECTED-INPUT', 'medium', 'CWE-79', 'User input reflected without encoding (possible XSS)',
          'A harmless marker containing <>"\' was reflected unescaped. This indicates missing output encoding; confirm manually in a browser context before calling it XSS.',
          `GET ${probePath} reflected marker verbatim.`,
          'Contextually encode all reflected input (HTML-escape at minimum); add CSP as defence-in-depth.'));
        break;
      }
    } catch { /* ignore */ }
  }

  // Open redirect parameters
  run('open-redirect');
  for (const probePath of [`/redirect?next=${encodeURIComponent(REDIRECT_PROBE)}`, `/?next=${encodeURIComponent(REDIRECT_PROBE)}`, `/login?returnUrl=${encodeURIComponent(REDIRECT_PROBE)}`]) {
    try {
      const res = await request(at(probePath));
      const loc = res.headers.location || '';
      if (res.status >= 300 && res.status < 400 && loc.startsWith('https://redirect-probe.example.invalid')) {
        findings.push(finding('OPEN-REDIRECT', 'medium', 'CWE-601', 'Open redirect via parameter',
          'The app redirects to an attacker-supplied external URL — useful for phishing with a trusted domain.',
          `GET ${probePath} -> ${res.status} Location: ${loc}`,
          'Allowlist relative paths only for redirect parameters; reject absolute/external URLs.'));
        break;
      }
    } catch { /* ignore */ }
  }

  // HTTP TRACE
  run('http-methods');
  try {
    const res = await request(base, { method: 'TRACE' });
    if (res.status === 200) findings.push(finding('HTTP-TRACE', 'low', 'CWE-693', 'HTTP TRACE method enabled',
      'TRACE can aid cross-site tracing attacks in legacy contexts; no reason to enable it.',
      `TRACE ${base.pathname} -> 200`,
      'Disable TRACE (and other unused methods) at the server/proxy.'));
  } catch { skipped.push('http-methods (probe failed)'); }

  // Mixed content
  run('mixed-content');
  findings.push(...checkMixedContent(home.body, base.protocol));

  // robots.txt sensitive paths
  run('robots-txt');
  try {
    const res = await request(at('/robots.txt'));
    if (res.status === 200) {
      const hits = parseRobotsSensitive(res.body);
      if (hits.length) findings.push(finding('ROBOTS-SENSITIVE', 'info', 'CWE-200', 'robots.txt advertises sensitive paths',
        'robots.txt is public and not an access control. Listing admin/backup paths tells attackers where to look.',
        `Disallow entries: ${hits.join(', ')}`,
        'Remove sensitive paths from robots.txt; protect them with real authentication.'));
    }
  } catch { /* no robots.txt is fine */ }

  // TLS basics
  if (base.protocol === 'https:') {
    run('tls');
    try {
      const info = await new Promise((resolve, reject) => {
        const socket = tls.connect({ host: base.hostname, port: Number(base.port) || 443, servername: base.hostname, rejectUnauthorized: false, timeout: 5000 }, () => {
          const cert = socket.getPeerCertificate();
          resolve({ protocol: socket.getProtocol(), validTo: cert && cert.valid_to });
          socket.end();
        });
        socket.on('error', reject);
        socket.on('timeout', () => { socket.destroy(); reject(new Error('tls timeout')); });
      });
      findings.push(...evaluateTls(info));
    } catch { skipped.push('tls (handshake failed)'); }
  } else skipped.push('tls (target is http)');

  findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || a.id.localeCompare(b.id));
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) bySeverity[f.severity]++;

  return {
    target: base.href,
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - started,
    checksRun, skipped, bySeverity, findings,
  };
}

/* ---------- report ---------- */

function renderMarkdown(result, { labLabel = false } = {}) {
  const lines = [];
  lines.push('# Vulnerability Scan Report');
  lines.push('');
  if (labLabel) lines.push('> **Local lab target** — deliberately misconfigured fixture server on localhost, built for this portfolio lab. Not a real system.');
  lines.push('');
  lines.push('## Executive summary');
  lines.push('');
  const total = result.findings.length;
  lines.push(total === 0
    ? `No findings on ${result.target} across ${result.checksRun.length} check groups. That is a good baseline, not a guarantee of security — see limitations.`
    : `Scanned ${result.target} and found **${total} finding(s)**: ${result.bySeverity.critical} critical, ${result.bySeverity.high} high, ${result.bySeverity.medium} medium, ${result.bySeverity.low} low, ${result.bySeverity.info} info. Fix critical/high first, then re-scan to verify.`);
  lines.push('');
  lines.push('## Scan metadata');
  lines.push('');
  lines.push(`- Target: ${result.target}`);
  lines.push(`- Scanned at: ${result.scannedAt}`);
  lines.push(`- Duration: ${result.durationMs} ms`);
  lines.push(`- Check groups run (${result.checksRun.length}): ${result.checksRun.join(', ')}`);
  if (result.skipped.length) lines.push(`- Skipped: ${result.skipped.join('; ')}`);
  lines.push('- Authorisation: localhost lab target, or explicit --i-own-this-target confirmation. Only scan systems you own or have written permission to test.');
  lines.push('');
  lines.push('## Findings (sorted by severity)');
  lines.push('');
  if (!total) lines.push('None.');
  else {
    lines.push('| # | Severity | ID | CWE | Finding |');
    lines.push('|---|---|---|---|---|');
    result.findings.forEach((f, i) => lines.push(`| ${i + 1} | ${f.severity} | ${f.id} | ${f.cwe} | ${f.title} |`));
    lines.push('');
    result.findings.forEach((f, i) => {
      lines.push(`### ${i + 1}. [${f.severity.toUpperCase()}] ${f.title} (${f.id}, ${f.cwe})`);
      lines.push('');
      lines.push(f.description);
      lines.push('');
      lines.push(`- **Evidence:** ${f.evidence}`);
      lines.push(`- **Remediation:** ${f.remediation}`);
      lines.push('');
    });
  }
  lines.push('## False-positive notes');
  lines.push('');
  lines.push('- **Reflected input** proves missing encoding of a harmless marker, not exploitable XSS. Confirm the reflection context (HTML body vs attribute vs JS) manually before escalating.');
  lines.push('- **/admin returning 200** may be a login page doing its job. It is flagged low/info for triage: verify auth, MFA and rate limiting rather than assuming exposure.');
  lines.push('- **Banner disclosure** is low severity on its own; it matters when the version maps to a known CVE.');
  lines.push('- **CORS wildcard + credentials** is rejected by browsers as a combination; the real risk is the broken logic behind it (often origin reflection). Verify with an Origin probe.');
  lines.push('- **robots.txt** entries are information disclosure only. The paths still need real access control.');
  lines.push('- Header findings are defence-in-depth. Missing CSP/HSTS does not mean the app is already compromised.');
  lines.push('');
  lines.push('## Limitations');
  lines.push('');
  lines.push('Lightweight lab scanner: no authenticated crawling, no JavaScript rendering, no real exploitation, no CVE database. Not a replacement for OWASP ZAP, Burp Suite or Nessus. Findings are triage leads for a human analyst.');
  lines.push('');
  return lines.join('\n');
}

module.exports = { scan, assertScope, evaluateTls, checkMixedContent, parseRobotsSensitive, renderMarkdown, SEVERITY_ORDER };
