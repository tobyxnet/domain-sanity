// Everything the checks can find. A finding has a code from this list, and
// values that say more about it. `domain` in the values is always the one whose
// record it is, which can be an included one or a parent.
const CODES = new Set([
  'SPF_NO_RECORD', // domain
  'SPF_MULTIPLE_RECORDS', // domain, count
  'SPF_INVALID_TERM', // domain, term
  'SPF_REPEATED_MODIFIER', // domain, name: redirect or exp
  'SPF_OPEN_TO_EVERYONE', // domain, term
  'SPF_LOOP', // domains: the way through the includes, back to the same one
  'SPF_TOO_MANY_LOOKUPS', // limit, costs: list of { term, lookups }
  'SPF_STOPPED_COUNTING',
  'SPF_TOO_MANY_VOID_LOOKUPS', // limit, terms: list of { term, domain }
  'SPF_VOID_LOOKUPS', // terms: list of { term, domain }
  'SPF_NEUTRAL', // domain
  'SPF_NEUTRAL_TERM', // domain, term
  'SPF_CONFLICTS_WITH_NULL_MX',
  'SPF_REQUIRED_INCLUDE_MISSING', // domain, include
  'SPF_REQUIRED_INCLUDE_UNUSED', // domain, include: it's after an "all"
  'SPF_REQUIRED_INCLUDE_WRONG_SIGN', // domain, include, sign
  'MX_NO_RECORDS',
  'MX_NULL',
  'MX_NULL_NEXT_TO_OTHERS',
  'MX_NO_ADDRESS', // servers
  'MX_REQUIRED_MISSING', // servers
  'MX_OTHER_SERVERS', // servers: the ones that aren't required
  'DMARC_NO_RECORD',
  'DMARC_MULTIPLE_RECORDS', // domain, count
  'DMARC_INVALID_POLICY', // domain
  'DMARC_POLICY', // domain, policy
  'DMARC_POLICY_NONE', // domain, policy
  'DMARC_SUBDOMAINS_NONE', // domain
  'DMARC_PARTLY_APPLIED', // domain, percent
  'DMARC_TEST_MODE', // domain
  'DNS_LOOKUP_FAILED', // error, message
  'INVALID_NAME', // message
  'UNEXPECTED_ERROR' // message
]);

function createFinding(code, values = {}) {
  // Protects us from typos in our own code
  if (!CODES.has(code)) {
    throw new TypeError(`Unknown finding: ${code}`);
  }

  return { code, values };
}

// For problems that end a check right away
class FindingError extends Error {
  constructor(code, values) {
    super(code);
    this.finding = createFinding(code, values);
  }
}

module.exports = { CODES, FindingError, createFinding };
