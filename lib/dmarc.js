const { FindingError } = require('./findings');
const { getTxtRecords } = require('./txt');

const POLICIES = new Set(['none', 'quarantine', 'reject']);

// A DMARC record starts with "v=DMARC1", followed by a semicolon or nothing
const DMARC_PREFIX = /^v\s*=\s*DMARC1\s*(;|$)/;

// Turns "v=DMARC1; p=none" into { v: 'dmarc1', p: 'none' }
function parseTags(record) {
  const tags = {};
  for (const part of record.split(';')) {
    const [name, ...value] = part.split('=');
    tags[name.trim().toLowerCase()] = value.join('=').trim().toLowerCase();
  }

  return tags;
}

// Returns the DMARC policy of a domain and the domain it comes from, or null
// if there is none. Without a record of its own, a subdomain inherits from its
// parent, so we walk up: a.b.example.com, b.example.com, example.com
async function getDmarcPolicy(domain, resolver) {
  const labels = domain.replace(/\.$/, '').split('.');

  for (let i = 0; i === 0 || i < labels.length - 1; i++) {
    const source = labels.slice(i).join('.');
    const txtRecords = await getTxtRecords(`_dmarc.${source}`, resolver);
    const records = txtRecords.filter((record) => DMARC_PREFIX.test(record));

    if (records.length > 1) {
      throw new FindingError('DMARC_MULTIPLE_RECORDS', {
        domain: source,
        count: records.length
      });
    }

    if (records.length === 1) {
      const { p, sp } = parseTags(records[0]);
      if (!POLICIES.has(p)) {
        throw new FindingError('DMARC_INVALID_POLICY', { domain: source });
      }

      // sp is the parent's policy for its subdomains; without it, p applies
      const inherited = i > 0;
      return { policy: inherited && POLICIES.has(sp) ? sp : p, source };
    }
  }

  return null;
}

module.exports = { getDmarcPolicy };
