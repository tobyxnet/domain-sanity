#!/usr/bin/env node
const process = require('node:process');
const { checkDomain, getExitCode } = require('./lib/check');
const { formatLine } = require('./lib/format');
const { readDomains } = require('./lib/input');
const resolver = require('./lib/resolver');

// In "domain-sanity ... | head -3", head stops reading after 3 lines. That's not
// a problem, so stop quietly. 141 is what other commands return in that case.
process.stdout.on('error', (err) => {
  if (err.code === 'EPIPE') {
    process.exit(141);
  }

  throw err;
});

async function main() {
  // The first two entries are node itself and this file
  const args = process.argv.slice(2);
  const json = args.includes('--json');
  const inputs = args.filter((arg) => arg !== '--json');
  if (inputs.length === 0) {
    console.error(
      'Usage: domain-sanity [--json] <domain, or file with one domain per line> [more...]'
    );
    process.exitCode = 2;
    return;
  }

  // Read everything first, so a missing file is reported before any checks run
  const domains = [];
  for (const input of inputs) {
    domains.push(...(await readDomains(input)));
  }

  const results = [];

  const statuses = new Set();
  for (const domain of domains) {
    for (const result of await checkDomain(domain, resolver)) {
      results.push(result);
      if (!json) {
        console.log(formatLine(result));
      }

      statuses.add(result.status);
    }
  }

  if (json) {
    console.log(JSON.stringify(results, null, 2));
  }

  process.exitCode = getExitCode(statuses);
}

main().catch((err) => {
  console.error(err.message);
  process.exitCode = 1;
});
