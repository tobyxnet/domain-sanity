const { readFile } = require('node:fs/promises');

// One domain per line; blank lines and lines starting with # are skipped
function parseDomains(text) {
  return text
    .split('\n')
    .map((line) => line.trim().toLowerCase())
    .filter((line) => line && !line.startsWith('#'));
}

// Takes the path of a file with domains, or a single domain.
// If a file with that name exists, the file wins.
async function readDomains(input) {
  try {
    return parseDomains(await readFile(input, 'utf8'));
  } catch (err) {
    // No such file: it's a domain if it has a dot and no slash
    if (err.code === 'ENOENT' && /^[^/]+\.[^/]+$/.test(input)) {
      return parseDomains(input);
    }

    throw err;
  }
}

module.exports = { readDomains };
