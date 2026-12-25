const { MAX_LOOKUPS, countSpfLookups } = require('./spf');

// Checks one domain and returns the line to print, and whether all is well.
// A failed check is a result too, so one bad domain doesn't stop the others.
async function checkDomain(domain, resolver) {
  try {
    const count = await countSpfLookups(domain, resolver);
    const ok = count <= MAX_LOOKUPS;
    return { ok, line: `${ok ? 'OK' : 'OVER'}\t${count}\t${domain}` };
  } catch (err) {
    return { ok: false, line: `ERROR\t-\t${domain}\t${err.message}` };
  }
}

module.exports = { checkDomain };
