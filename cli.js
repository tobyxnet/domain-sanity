#!/usr/bin/env node
const process = require('node:process');
const { checkDomain, getExitCode } = require('./lib/check');
const { formatLine } = require('./lib/format');
const { readDomains } = require('./lib/input');
const resolver = require('./lib/resolver');

async function main() {
  // The first two entries are node itself and this file
  const inputs = process.argv.slice(2);
  if (inputs.length === 0) {
    console.error(
      'Usage: domain-sanity <domain, or file with one domain per line> [more...]'
    );
    process.exitCode = 2;
    return;
  }

  // Read everything first, so a missing file is reported before any checks run
  const domains = [];
  for (const input of inputs) {
    domains.push(...(await readDomains(input)));
  }

  const statuses = new Set();
  for (const domain of domains) {
    for (const result of await checkDomain(domain, resolver)) {
      console.log(formatLine(result));
      statuses.add(result.status);
    }
  }

  process.exitCode = getExitCode(statuses);
}

main().catch((err) => {
  console.error(err.message);
  process.exitCode = 1;
});
