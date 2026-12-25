const { MAX_LOOKUPS, countSpfLookups } = require('./spf');

// Checks one domain and returns the line to print, and whether all is well.
// A failed check is a result too, so one bad domain doesn't stop the others.
async function checkDomain(domain, resolver) {
  try {
    const count = await countSpfLookups(domain, resolver);
    const ok = count <= MAX_LOOKUPS;
    return { ok, line: `${domain}\t${count}\t${ok ? 'ok' : 'TOO MANY'}` };
  } catch (err) {
    return { ok: false, line: `${domain}\t-\terror: ${err.message}` };
  }
}

module.exports = { checkDomain };
