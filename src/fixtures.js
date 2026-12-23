'use strict';
/** Local fixture targets: one deliberately misconfigured, one hardened. */
const http = require('node:http');

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function createMisconfiguredServer() {
  return http.createServer((req, res) => {
    const url = new URL(req.url, 'http://localhost');
    res.setHeader('Server', 'Apache/2.4.49 (Unix)');
    res.setHeader('X-Powered-By', 'Express');
    if (req.headers.origin) {
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Allow-Credentials', 'true');
    }
    if (req.method === 'TRACE') { res.writeHead(200); return res.end('TRACE echo'); }
    switch (url.pathname) {
      case '/':
        res.setHeader('Set-Cookie', 'session=lab-session-value; Path=/');
        res.writeHead(200, { 'Content-Type': 'text/html' });
        return res.end('<html><body><h1>Misconfigured lab app</h1></body></html>');
      case '/.git/HEAD':
        res.writeHead(200); return res.end('ref: refs/heads/main\n');
      case '/.env':
        res.writeHead(200); return res.end('LAB_ONLY_SECRET=not-a-real-secret\n');
      case '/admin':
        res.writeHead(200, { 'Content-Type': 'text/html' });
        return res.end('<h1>Admin panel (no auth in lab fixture)</h1>');
      case '/search': {
        const q = url.searchParams.get('q') || '';
        res.writeHead(200, { 'Content-Type': 'text/html' });
        return res.end(`<html><body>Results for: ${q}</body></html>`); // unescaped on purpose
      }
      case '/redirect': {
        const next = url.searchParams.get('next') || '/';
        res.writeHead(302, { Location: next });
        return res.end();
      }
      case '/robots.txt':
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        return res.end('User-agent: *\nDisallow: /admin\nDisallow: /backup\n');
      default:
        res.writeHead(404); return res.end('not found');
    }
  });
}

function createHardenedServer() {
  return http.createServer((req, res) => {
    const url = new URL(req.url, 'http://localhost');
    res.setHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'");
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    if (req.headers.origin === 'https://app.example.com') {
      res.setHeader('Access-Control-Allow-Origin', 'https://app.example.com');
      res.setHeader('Vary', 'Origin');
    }
    if (req.method === 'TRACE') { res.writeHead(405); return res.end('method not allowed'); }
    switch (url.pathname) {
      case '/':
        res.setHeader('Set-Cookie', 'session=lab-session-value; Path=/; HttpOnly; Secure; SameSite=Strict');
        res.writeHead(200, { 'Content-Type': 'text/html' });
        return res.end('<html><body><h1>Hardened lab app</h1></body></html>');
      case '/search': {
        const q = url.searchParams.get('q') || '';
        res.writeHead(200, { 'Content-Type': 'text/html' });
        return res.end(`<html><body>Results for: ${escapeHtml(q)}</body></html>`);
      }
      case '/redirect': {
        const next = url.searchParams.get('next') || '/';
        const safe = next.startsWith('/') && !next.startsWith('//') ? next : '/';
        res.writeHead(302, { Location: safe });
        return res.end();
      }
      case '/robots.txt':
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        return res.end('User-agent: *\nDisallow: /cgi-bin/\n');
      default:
        res.writeHead(404); return res.end('not found');
    }
  });
}

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${server.address().port}/`)));
}

module.exports = { createMisconfiguredServer, createHardenedServer, listen, escapeHtml };
