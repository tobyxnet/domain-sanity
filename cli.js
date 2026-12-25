#!/usr/bin/env node
const process = require('node:process');
const { checkDomain, getExitCode } = require('./lib/check');
const { readDomains } = require('./lib/input');

async function main() {
  const input = process.argv[2];
  if (!input) {
    console.error(
      'Usage: domain-sanity <domain, or file with one domain per line>'
    );
    process.exitCode = 2;
    return;
  }

  const statuses = new Set();
  for (const domain of await readDomains(input)) {
    for (const { status, line } of await checkDomain(domain)) {
      console.log(line);
      statuses.add(status);
    }
  }

  process.exitCode = getExitCode(statuses);
}

main().catch((err) => {
  console.error(err.message);
  process.exitCode = 1;
});
