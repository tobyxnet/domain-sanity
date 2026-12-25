#!/usr/bin/env node
const { readFile } = require('node:fs/promises');
const process = require('node:process');
const { checkDomain } = require('./lib/check');

// One domain per line; blank lines and lines starting with # are skipped
function parseDomains(text) {
  return text
    .split('\n')
    .map((line) => line.trim().toLowerCase())
    .filter((line) => line && !line.startsWith('#'));
}

async function main() {
  const file = process.argv[2];
  if (!file) {
    console.error('Usage: domain-sanity <file with one domain per line>');
    process.exitCode = 2;
    return;
  }

  const domains = parseDomains(await readFile(file, 'utf8'));

  for (const domain of domains) {
    for (const { ok, line } of await checkDomain(domain)) {
      console.log(line);
      if (!ok) {
        process.exitCode = 1;
      }
    }
  }
}

main().catch((err) => {
  console.error(err.message);
  process.exitCode = 1;
});
