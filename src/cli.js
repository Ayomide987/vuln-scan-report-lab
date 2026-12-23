#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const { scan, renderMarkdown } = require('./scanner');
const { createMisconfiguredServer, createHardenedServer, listen } = require('./fixtures');

function parseArgs(argv) {
  const opts = {};
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--i-own-this-target') opts.iOwnThisTarget = true;
    else if (a === '--confirm-hostname') opts.confirmHostname = argv[++i];
    else if (a === '--out') opts.out = argv[++i];
    else if (a === '--json') opts.json = argv[++i];
    else if (a === '--fixture') opts.fixture = argv[++i];
    else positional.push(a);
  }
  opts.target = positional[0];
  return opts;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  let server = null;
  let target = opts.target;
  let labLabel = false;
  if (opts.fixture) {
    if (!['misconfigured', 'hardened'].includes(opts.fixture)) {
      console.error('Usage: --fixture misconfigured|hardened');
      process.exit(64);
    }
    server = opts.fixture === 'misconfigured' ? createMisconfiguredServer() : createHardenedServer();
    target = await listen(server);
    labLabel = true;
    console.error(`[lab] ${opts.fixture} fixture at ${target}`);
  }
  if (!target) {
    console.error('Usage: node src/cli.js <url> [--i-own-this-target --confirm-hostname <host>] [--out report.md] [--json report.json]');
    console.error('   or: node src/cli.js --fixture misconfigured|hardened [--out report.md] [--json report.json]');
    console.error('Only scan systems you own or have written permission to test. Localhost is allowed by default.');
    process.exit(64);
  }
  try {
    const result = await scan(target, opts);
    const md = renderMarkdown(result, { labLabel });
    if (opts.out) { fs.writeFileSync(opts.out, md); console.error(`[lab] Markdown report -> ${opts.out}`); }
    else process.stdout.write(md + '\n');
    if (opts.json) { fs.writeFileSync(opts.json, JSON.stringify(result, null, 2)); console.error(`[lab] JSON report -> ${opts.json}`); }
    console.error(`[lab] ${result.findings.length} finding(s): ` +
      Object.entries(result.bySeverity).map(([k, v]) => `${k}=${v}`).join(' '));
    process.exitCode = (result.bySeverity.critical + result.bySeverity.high) > 0 ? 2 : 0;
  } catch (err) {
    console.error(`[lab] ${err.message}`);
    process.exitCode = 1;
  } finally {
    if (server) server.close();
  }
}

main();
