const tangerine = require('./resolver');

// Returns the TXT records of a domain as a list of strings, or an empty list
// if there are none. `resolver` can be replaced, so the tests can run without
// real DNS.
async function getTxtRecords(domain, resolver = tangerine) {
  try {
    const records = await resolver.resolveTxt(domain);
    // Long records arrive in chunks, which are joined without spaces
    // (RFC 7208, section 3.3)
    return records.map((chunks) => chunks.join(''));
  } catch (err) {
    // The domain doesn't exist, or has no TXT records at all
    if (err.code === 'ENOTFOUND' || err.code === 'ENODATA') {
      return [];
    }

    throw err;
  }
}

module.exports = { getTxtRecords };
