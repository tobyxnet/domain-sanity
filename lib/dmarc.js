const { FindingError, createFinding } = require('./findings');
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

// How many percent of the mail the policy is meant for. Servers ignore an invalid
// number, and without one it's everything.
function getPercent(pct) {
  return /^\d+$/.test(pct) && Number(pct) <= 100 ? Number(pct) : 100;
}

// Lists what weakens a policy. `policy` is the one that applies to the domain we
// check, and `inherited` says if it comes from a parent.
function findProblems({ sp, pct, t }, policy, source, inherited) {
  const problems = [];

  // With "none", nothing is protected anyway, and that has its own warning
  if (policy === 'none') {
    return problems;
  }

  if (sp === 'none' && !inherited) {
    problems.push(createFinding('DMARC_SUBDOMAINS_NONE', { domain: source }));
  }

  // Mail that isn't covered gets the next weaker policy. For reject that's
  // quarantine, which is still fine, but for quarantine it's none
  // (RFC 7489, section 6.6.4). The new version of DMARC replaces pct with t=y,
  // a test mode that does the same for all mail.
  if (policy === 'quarantine') {
    const percent = getPercent(pct);
    if (percent < 100) {
      problems.push(
        createFinding('DMARC_PARTLY_APPLIED', { domain: source, percent })
      );
    }

    if (t === 'y') {
      problems.push(createFinding('DMARC_TEST_MODE', { domain: source }));
    }
  }

  return problems;
}

// Returns the DMARC policy of a domain, the domain it comes from and a list of
// problems that weaken it, or null if there is no policy. Without a record of
// its own, a subdomain inherits from its parent, so we walk up:
// a.b.example.com, b.example.com, example.com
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
      const tags = parseTags(records[0]);
      const { p, sp } = tags;
      if (!POLICIES.has(p)) {
        throw new FindingError('DMARC_INVALID_POLICY', { domain: source });
      }

      // sp is the parent's policy for its subdomains; without it, p applies
      const inherited = i > 0;
      const policy = inherited && POLICIES.has(sp) ? sp : p;
      const problems = findProblems(tags, policy, source, inherited);
      return { policy, source, problems };
    }
  }

  return null;
}

module.exports = { getDmarcPolicy };
