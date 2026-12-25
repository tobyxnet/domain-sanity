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

// A single "." as the mail server means "this domain takes no mail" (RFC 7505)
function isNullMx(record) {
  return record.exchange === '.' || record.exchange === '';
}

// Does this mail server name have an IPv4 or IPv6 address?
async function resolves(host, resolver = tangerine) {
  for (const method of ['resolve4', 'resolve6']) {
    try {
      const addresses = await resolver[method](host);
      if (addresses.length > 0) {
        return true;
      }
    } catch (err) {
      if (err.code !== 'ENOTFOUND' && err.code !== 'ENODATA') {
        throw err;
      }
    }
  }

  return false;
}

module.exports = { getMxRecords, isNullMx, resolves };
