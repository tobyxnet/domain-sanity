const Tangerine = require('tangerine');

// One resolver for the whole tool, so its cache is shared between lookups
const tangerine = new Tangerine();

// An SPF record starts with "v=spf1", followed by a space or nothing
// (RFC 7208, section 4.5)
const SPF_PREFIX = /^v=spf1(\s|$)/i;

async function getSpfRecord(domain) {
  let records;
  try {
    records = await tangerine.resolveTxt(domain);
  } catch (error) {
    // The domain doesn't exist, or has no TXT records at all
    if (error.code === 'ENOTFOUND' || error.code === 'ENODATA') {
      return null;
    }

    throw error;
  }

  // Long TXT records arrive in chunks, which are joined without spaces
  // (RFC 7208, section 3.3)
  const spfRecords = records
    .map((chunks) => chunks.join(''))
    .filter((record) => SPF_PREFIX.test(record));

  if (spfRecords.length > 1) {
    throw new Error(
      `${domain} has ${spfRecords.length} SPF records, only one is allowed`
    );
  }

  return spfRecords[0] ?? null;
}

module.exports = { getSpfRecord };
