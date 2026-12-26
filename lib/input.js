const { readFile } = require('node:fs/promises');
const { isDomainName } = require('./domain-name');

// One domain per line; blank lines and lines starting with # are skipped.
// Throws an error that lists every line that isn't a domain. `file` is only used
// to say where those lines are.
function parseDomains(text, file) {
  const domains = [];
  const problems = [];
  for (const [index, line] of text.split('\n').entries()) {
    const value = line.trim();
    if (!value || value.startsWith('#')) {
      continue;
    }

    if (isDomainName(value)) {
      domains.push(value.toLowerCase());
    } else {
      problems.push(`${file}, line ${index + 1}: "${value}" isn't a domain`);
    }
  }

  if (problems.length > 0) {
    throw new Error(problems.join('\n'));
  }

  return domains;
}

// Takes the path of a file with domains, or a single domain.
// If a file with that name exists, the file wins.
async function readDomains(input) {
  let text;
  try {
    text = await readFile(input, 'utf8');
  } catch (err) {
    if (err.code !== 'ENOENT') {
      throw new Error(`"${input}" can't be read: ${err.message}`);
    }

    if (!isDomainName(input)) {
      throw new Error(`"${input}" is neither a file nor a domain`);
    }

    return [input.toLowerCase()];
  }

  return parseDomains(text, input);
}

module.exports = { readDomains };
