'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { scan, assertScope, evaluateTls, checkMixedContent, parseRobotsSensitive, renderMarkdown } = require('../src/scanner');
const { createMisconfiguredServer, createHardenedServer, listen } = require('../src/fixtures');

let badServer, goodServer, badUrl, goodUrl, badResult, goodResult;
before(async () => {
  badServer = createMisconfiguredServer();
  goodServer = createHardenedServer();
  badUrl = await listen(badServer);
  goodUrl = await listen(goodServer);
  badResult = await scan(badUrl);
  goodResult = await scan(goodUrl);
});
after(() => { badServer.close(); goodServer.close(); });

const ids = (r) => r.findings.map((f) => f.id);

/* scope guard */
test('scope: localhost allowed by default', () => {
  assert.equal(assertScope('http://127.0.0.1:8080/').hostname, '127.0.0.1');
  assert.equal(assertScope('http://localhost:3000/').hostname, 'localhost');
});
test('scope: public target refused without ownership flag', () => {
  assert.throws(() => assertScope('https://example.com/'), /Refusing to scan non-localhost/);
});
test('scope: public target refused with flag but wrong hostname confirmation', () => {
  assert.throws(() => assertScope('https://example.com/', { iOwnThisTarget: true, confirmHostname: 'other.com' }), /confirmation mismatch/);
});
test('scope: public target allowed only with flag + exact hostname', () => {
  assert.equal(assertScope('https://example.com/', { iOwnThisTarget: true, confirmHostname: 'example.com' }).hostname, 'example.com');
});
test('scope: non-http scheme refused', () => {
  assert.throws(() => assertScope('ftp://127.0.0.1/'), /Only http\/https/);
});

/* misconfigured fixture: every check fires */
for (const id of ['HDR-CSP', 'HDR-XCTO', 'HDR-FRAME', 'HDR-REFERRER', 'COOKIE-FLAGS',
  'BANNER-DISCLOSURE', 'CORS-WILDCARD-CREDS', 'PATH-EXPOSURE', 'REFLECTED-INPUT',
  'OPEN-REDIRECT', 'HTTP-TRACE', 'ROBOTS-SENSITIVE']) {
  test(`misconfigured fixture flagged: ${id}`, () => assert.ok(ids(badResult).includes(id), `missing ${id}: ${ids(badResult)}`));
}
test('misconfigured: .git, .env and /admin each reported', () => {
  const paths = badResult.findings.filter((f) => f.id === 'PATH-EXPOSURE');
  assert.equal(paths.length, 3);
  assert.equal(paths.filter((f) => f.severity === 'high').length, 2);
});
test('misconfigured: findings sorted by severity, counts add up', () => {
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const seq = badResult.findings.map((f) => order[f.severity]);
  assert.deepEqual(seq, [...seq].sort((a, b) => a - b));
  const sum = Object.values(badResult.bySeverity).reduce((a, b) => a + b, 0);
  assert.equal(sum, badResult.findings.length);
  assert.ok(badResult.bySeverity.high >= 3);
});
test('every finding carries id/severity/CWE/evidence/remediation', () => {
  for (const f of badResult.findings) {
    assert.match(f.cwe, /^CWE-\d+$/);
    assert.ok(f.evidence.length > 5 && f.remediation.length > 5 && f.description.length > 10);
  }
});

/* hardened fixture: passes */
test('hardened fixture: zero findings (near-pass discipline)', () => {
  assert.deepEqual(goodResult.findings, [], JSON.stringify(goodResult.findings, null, 2));
});
test('hardened fixture: no high/medium findings', () => {
  assert.equal(goodResult.bySeverity.high + goodResult.bySeverity.medium + goodResult.bySeverity.critical, 0);
});

/* TLS evaluator (mocked) */
test('tls: TLSv1.0 flagged high', () => {
  const f = evaluateTls({ protocol: 'TLSv1', validTo: new Date(Date.now() + 90 * 864e5).toISOString() });
  assert.equal(f.length, 1); assert.equal(f[0].id, 'TLS-VERSION'); assert.equal(f[0].severity, 'high');
});
test('tls: expired cert flagged high', () => {
  const f = evaluateTls({ protocol: 'TLSv1.3', validTo: new Date(Date.now() - 864e5).toISOString() });
  assert.equal(f[0].id, 'TLS-CERT-EXPIRY'); assert.equal(f[0].severity, 'high');
});
test('tls: cert expiring within 30 days flagged medium', () => {
  const f = evaluateTls({ protocol: 'TLSv1.2', validTo: new Date(Date.now() + 10 * 864e5).toISOString() });
  assert.equal(f[0].severity, 'medium');
});
test('tls: TLSv1.3 + healthy cert passes', () => {
  assert.deepEqual(evaluateTls({ protocol: 'TLSv1.3', validTo: new Date(Date.now() + 90 * 864e5).toISOString() }), []);
});

/* mixed content + robots helpers */
test('mixed content flagged on https, ignored on http', () => {
  const body = '<script src="http://cdn.example.invalid/x.js"></script>';
  assert.equal(checkMixedContent(body, 'https:')[0].id, 'MIXED-CONTENT');
  assert.deepEqual(checkMixedContent(body, 'http:'), []);
  assert.deepEqual(checkMixedContent('<script src="https://cdn.example.invalid/x.js"></script>', 'https:'), []);
});
test('robots: sensitive disallows parsed, benign ignored', () => {
  assert.deepEqual(parseRobotsSensitive('Disallow: /admin\nDisallow: /cgi-bin/\nDisallow: /backup/'), ['/admin', '/backup/']);
});

/* report generation */
test('markdown report: summary, metadata, table, false positives, limitations', () => {
  const md = renderMarkdown(badResult, { labLabel: true });
  for (const s of ['# Vulnerability Scan Report', 'Local lab target', '## Executive summary',
    '## Scan metadata', '## Findings (sorted by severity)', '| # | Severity | ID | CWE | Finding |',
    '## False-positive notes', '## Limitations', 'Evidence:', 'Remediation:']) {
    assert.ok(md.includes(s), `report missing: ${s}`);
  }
});
test('markdown report for clean scan says no findings', () => {
  assert.ok(renderMarkdown(goodResult).includes('No findings'));
});
test('scan metadata recorded', () => {
  assert.ok(badResult.checksRun.length >= 9);
  assert.ok(badResult.durationMs >= 0 && badResult.scannedAt);
  assert.ok(badResult.skipped.some((s) => s.includes('tls')));
});
