// Returns the TXT records of a domain as a list of strings, or an empty list
// if there are none. `resolver` does the DNS lookups and comes from the caller:
// cli.js passes in tangerine, the tests a fake one.
async function getTxtRecords(domain, resolver) {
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
