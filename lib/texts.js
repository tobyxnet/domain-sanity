// What our command says about each finding. Other projects can use the codes and
// write their own texts. `domain` is the one that was checked, so a text can
// mention when a record belongs to another one.

const listVoidTerms = (terms, domain) =>
  terms
    .map(({ term, domain: source }) =>
      source === domain ? term : `${term} in ${source}`
    )
    .join(', ');

const describePolicy = ({ policy, domain: source }, domain) =>
  source === domain
    ? `policy is ${policy}`
    : `policy is ${policy}, inherited from ${source}`;

const TEXTS = {
  SPF_NO_RECORD: ({ domain }) => `${domain} has no SPF record`,
  SPF_MULTIPLE_RECORDS: ({ domain, count }) =>
    `${domain} has ${count} SPF records, only one is allowed`,
  SPF_INVALID_TERM: ({ domain, term }) =>
    `${domain} contains an invalid SPF term: ${term}`,
  SPF_REPEATED_MODIFIER: ({ domain, name }) =>
    `${domain} has ${name}= more than once, only one is allowed`,
  SPF_OPEN_TO_EVERYONE: ({ domain, term }) =>
    `${term} lets anyone send as ${domain}`,
  SPF_LOOP: ({ domains }) => `SPF loop: ${domains.join(' -> ')}`,
  SPF_TOO_MANY_LOOKUPS: ({ costs }) =>
    costs.map(({ term, lookups }) => `${term} ${lookups}`).join(', '),
  SPF_STOPPED_COUNTING: () => 'stopped counting',
  SPF_TOO_MANY_VOID_LOOKUPS: ({ limit, terms }, domain) =>
    `${
      terms.length
    } terms find nothing, only ${limit} are allowed: ${listVoidTerms(
      terms,
      domain
    )}`,
  SPF_VOID_LOOKUPS: ({ terms }, domain) =>
    `finds nothing and should be removed: ${listVoidTerms(terms, domain)}`,
  SPF_NEUTRAL: ({ domain }) =>
    `${domain} has no opinion on other senders, change to ~all or -all in due time`,
  SPF_NEUTRAL_TERM: ({ domain, term }) =>
    `${term} leaves ${domain} without an opinion on fake mail, remove it`,
  SPF_CONFLICTS_WITH_NULL_MX: () =>
    'NULL RECORD but SPF is not exactly v=spf1 -all',
  SPF_REQUIRED_INCLUDE_MISSING: ({ include }) =>
    `include:${include} is missing`,
  SPF_REQUIRED_INCLUDE_UNUSED: ({ include }) =>
    `include:${include} is never used, move it in front of the all`,
  SPF_REQUIRED_INCLUDE_WRONG_SIGN: ({ include, sign }) =>
    `${sign}include:${include} doesn't allow it to send, remove the ${sign}`,
  MX_NO_RECORDS: () => 'NO RECORDS',
  MX_NULL: () => 'NULL RECORD',
  MX_NULL_NEXT_TO_OTHERS: () => 'NULL RECORD next to others',
  MX_NO_ADDRESS: ({ servers }) => `no address: ${servers.join(', ')}`,
  MX_REQUIRED_MISSING: ({ servers }) => `missing: ${servers.join(', ')}`,
  MX_OTHER_SERVERS: ({ servers }) =>
    `not one of the required servers, remove: ${servers.join(', ')}`,
  DMARC_NO_RECORD: () => 'NO RECORDS',
  DMARC_MULTIPLE_RECORDS: ({ domain, count }) =>
    `${domain} has ${count} DMARC records, only one is allowed`,
  DMARC_INVALID_POLICY: ({ domain }) =>
    `${domain} has a DMARC record without a valid p=`,
  DMARC_POLICY: describePolicy,
  DMARC_POLICY_NONE: (values, domain) =>
    `${describePolicy(
      values,
      domain
    )}, change to quarantine or reject in due time`,
  DMARC_SUBDOMAINS_NONE: () =>
    'sp=none leaves subdomains unprotected, change to quarantine or reject in due time',
  DMARC_PARTLY_APPLIED: ({ percent }) =>
    `pct=${percent} leaves the other ${
      100 - percent
    }% of mail unprotected, remove it in due time`,
  DMARC_TEST_MODE: () =>
    't=y is only a test and protects nothing, remove it in due time',
  DNS_LOOKUP_FAILED: ({ message }) => message,
  INVALID_NAME: ({ message }) => message,
  UNEXPECTED_ERROR: ({ message }) => message
};

module.exports = { TEXTS };
