const tangerine = require('./resolver');

// An SPF record starts with "v=spf1", followed by a space or nothing
// (RFC 7208, section 4.5)
const SPF_PREFIX = /^v=spf1(\s|$)/i;

// `resolver` can be replaced, so the tests can run without real DNS
async function getSpfRecord(domain, resolver = tangerine) {
  let records;
  try {
    records = await resolver.resolveTxt(domain);
  } catch (err) {
    // The domain doesn't exist, or has no TXT records at all
    if (err.code === 'ENOTFOUND' || err.code === 'ENODATA') {
      return null;
    }

    throw err;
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

// Is this record exactly "v=spf1 -all", meaning "this domain sends no mail"?
function isDenyAll(record) {
  return /^v=spf1\s+-all\s*$/i.test(record);
}

// More lookups than this make SPF fail with a permerror (RFC 7208, section 4.6.4)
const MAX_LOOKUPS = 10;

// Terms that make the receiving server do a DNS lookup (RFC 7208, section 4.6.4).
// ip4, ip6 and all are answered from the record itself, and exp is
// explicitly left out of the count.
const LOOKUP_TERMS = new Set([
  'include',
  'a',
  'mx',
  'ptr',
  'exists',
  'redirect'
]);

// Splits a term like "~include:_spf.example.com" into its name ("include")
// and value ("_spf.example.com"), ignoring the qualifier (+, -, ~ or ?)
function parseTerm(term) {
  const withoutQualifier = term.replace(/^[+\-~?]/, '');
  const match = /^([a-z][\w.-]*)[:=/]?(.*)$/i.exec(withoutQualifier);
  if (!match) {
    return { name: '', value: '' };
  }

  return { name: match[1].toLowerCase(), value: match[2].toLowerCase() };
}

// Counts the DNS lookups that checking this domain's SPF record costs.
// `chain` holds the domains we came through, to detect include loops.
async function countSpfLookups(domain, resolver = tangerine, chain = []) {
  if (chain.includes(domain)) {
    throw new Error(`SPF loop: ${[...chain, domain].join(' -> ')}`);
  }

  const record = await getSpfRecord(domain, resolver);
  if (!record) {
    throw new Error(`${domain} has no SPF record`);
  }

  // Skip "v=spf1" and split the rest on any whitespace
  const terms = record
    .trim()
    .split(/\s+/)
    .slice(1)
    .map((term) => parseTerm(term));
  const hasAll = terms.some((term) => term.name === 'all');

  let count = 0;
  for (const { name, value } of terms) {
    if (!LOOKUP_TERMS.has(name)) {
      continue;
    }

    // A redirect is ignored when the record has an "all" mechanism
    // (RFC 7208, section 6.1)
    if (name === 'redirect' && hasAll) {
      continue;
    }

    count += 1;

    // include and redirect load another record, whose lookups count too.
    // Macros like %{i} depend on the sender, so we can't follow those.
    if ((name === 'include' || name === 'redirect') && !value.includes('%')) {
      count += await countSpfLookups(value, resolver, [...chain, domain]);
    }
  }

  return count;
}

module.exports = { MAX_LOOKUPS, getSpfRecord, isDenyAll, countSpfLookups };
