#!/usr/bin/env node
const process = require('node:process');
const { parseArgs } = require('node:util');
const { checkDomain, getExitCode } = require('./lib/check');
const { isDomainName } = require('./lib/domain-name');
const { formatJson, formatLine, hideControlCodes } = require('./lib/format');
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

const USAGE = `Usage: domain-sanity [options] <domain, or file with one domain per line> [more...]

Options:
  --json                      print the results as JSON
  --require-include <domain>  report an error if the SPF record doesn't include
                              this domain
  --require-mx <server>       report an error if this mail server is missing, or
                              if there are others that you didn't require

You can use --require-include and --require-mx several times.`;

// Splits what was typed into options and inputs. It throws an error if there's
// an option we don't know, or one without a valid value.
function readArguments() {
  const { values, positionals } = parseArgs({
    options: {
      json: { type: 'boolean', default: false },
      'require-include': { type: 'string', multiple: true, default: [] },
      'require-mx': { type: 'string', multiple: true, default: [] }
    },
    allowPositionals: true
  });

  for (const name of ['require-include', 'require-mx']) {
    const invalid = values[name].find((value) => !isDomainName(value));
    if (invalid !== undefined) {
      throw new Error(`--${name} needs a domain, not "${invalid}"`);
    }
  }

  return {
    json: values.json,
    requirements: {
      requiredIncludes: values['require-include'],
      requiredMx: values['require-mx']
    },
    inputs: positionals
  };
}

function showUsage(problem) {
  console.error(problem ? `${problem}\n\n${USAGE}` : USAGE);
  process.exitCode = 2;
}

async function main() {
  let options;
  try {
    options = readArguments();
  } catch (err) {
    showUsage(err.message);
    return;
  }

  const { json, requirements, inputs } = options;
  if (inputs.length === 0) {
    showUsage();
    return;
  }

  // Read everything first, so all wrong inputs are reported before any checks run
  const domains = [];
  let hasWrongInput = false;
  for (const input of inputs) {
    try {
      domains.push(...(await readDomains(input)));
    } catch (err) {
      hasWrongInput = true;
      for (const line of err.message.split('\n')) {
        console.error(hideControlCodes(line));
      }
    }
  }

  if (hasWrongInput) {
    process.exitCode = 2;
    return;
  }

  const results = [];

  const statuses = new Set();
  for (const domain of domains) {
    const found = await checkDomain(domain, resolver, requirements);
    for (const result of found) {
      results.push(result);
      if (!json) {
        console.log(formatLine(result));
      }

      statuses.add(result.status);
    }
  }

  if (json) {
    console.log(formatJson(results));
  }

  process.exitCode = getExitCode(statuses);
}

main().catch((err) => {
  console.error(err.message);
  process.exitCode = 1;
});
