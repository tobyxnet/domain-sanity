#!/usr/bin/env node
const { readFile } = require('node:fs/promises');
const process = require('node:process');
const { MAX_LOOKUPS, countSpfLookups } = require('./lib/spf');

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
    try {
      const count = await countSpfLookups(domain);
      const tooMany = count > MAX_LOOKUPS;
      console.log(`${domain}\t${count}\t${tooMany ? 'TOO MANY' : 'ok'}`);
      if (tooMany) {
        process.exitCode = 1;
      }
    } catch (error) {
      console.log(`${domain}\t-\terror: ${error.message}`);
      process.exitCode = 1;
    }
  }
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
