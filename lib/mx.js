const tangerine = require('./resolver');

// Returns the domain's MX records, most preferred first (lowest priority
// number), or an empty list if there are none
async function getMxRecords(domain, resolver = tangerine) {
  let records;
  try {
    records = await resolver.resolveMx(domain);
  } catch (err) {
    // The domain doesn't exist, or has no MX records
    if (err.code === 'ENOTFOUND' || err.code === 'ENODATA') {
      return [];
    }

    throw err;
  }

  // DNS returns them in any order
  return [...records].sort((a, b) => a.priority - b.priority);
}

module.exports = { getMxRecords };
