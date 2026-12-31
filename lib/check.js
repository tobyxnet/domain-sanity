const { getDmarcPolicy } = require('./dmarc');
const { isDomainName, normalize } = require('./domain-name');
const { FindingError, createFinding } = require('./findings');
const { getMxRecords, isNullMx, resolves } = require('./mx');
const { rememberAnswers } = require('./remember-answers');
const {
  MAX_LOOKUPS,
  MAX_VOID_LOOKUPS,
  STOP_COUNTING_AFTER,
  findIncludeProblem,
  findNeutralDomain,
  findNeutralTerm,
  findVoidTerms,
  getSpfCosts,
  getSpfRecord,
  isDenyAll,
  sumLookups
} = require('./spf');

// Does this domain say, with a null MX record, that it takes no mail?
async function hasNullMx(domain, resolver) {
  try {
    const records = await getMxRecords(domain, resolver);
    return records.length === 1 && isNullMx(records[0]);
  } catch {
    // checkMx reports a failed MX lookup, so SPF is checked as usual
    return false;
  }
}

async function checkSpf(domain, resolver, { requiredIncludes }) {
  // A domain that takes no mail shouldn't send any either, because bounces
  // and replies would have nowhere to go (RFC 7505, section 4.2)
  if (await hasNullMx(domain, resolver)) {
    const record = await getSpfRecord(domain, resolver);
    if (!isDenyAll(record)) {
      return {
        status: 'ERROR',
        count: record ? sumLookups(await getSpfCosts(domain, resolver)) : null,
        findings: [createFinding('SPF_CONFLICTS_WITH_NULL_MX')]
      };
    }
  }

  const costs = await getSpfCosts(domain, resolver);
  const count = sumLookups(costs);

  const problems = [];
  for (const include of requiredIncludes) {
    const problem = await findIncludeProblem(domain, include, resolver);
    if (problem) {
      problems.push(problem);
    }
  }

  if (count > MAX_LOOKUPS) {
    // Show where the lookups go, most expensive first
    const finding = createFinding('SPF_TOO_MANY_LOOKUPS', {
      limit: MAX_LOOKUPS,
      costs: [...costs].sort((a, b) => b.lookups - a.lookups)
    });
    return { status: 'OVER', count, findings: [finding, ...problems] };
  }

  let voidTerms;
  try {
    voidTerms = await findVoidTerms(domain, resolver);
  } catch (err) {
    return addFailure(err, problems, count);
  }

  if (voidTerms.length > MAX_VOID_LOOKUPS) {
    const finding = createFinding('SPF_TOO_MANY_VOID_LOOKUPS', {
      limit: MAX_VOID_LOOKUPS,
      terms: voidTerms
    });
    return { status: 'ERROR', count, findings: [finding, ...problems] };
  }

  const warnings = [];

  // Valid, but it doesn't tell servers what to do with fake mail
  const neutral = await findNeutralDomain(domain, resolver);
  if (neutral) {
    warnings.push(createFinding('SPF_NEUTRAL', { domain: neutral }));
  }

  // This one makes even a -all useless, because servers never get that far
  const neutralTerm = await findNeutralTerm(domain, resolver);
  if (neutralTerm) {
    warnings.push(createFinding('SPF_NEUTRAL_TERM', neutralTerm));
  }

  if (voidTerms.length > 0) {
    warnings.push(createFinding('SPF_VOID_LOOKUPS', { terms: voidTerms }));
  }

  if (problems.length > 0) {
    return { status: 'ERROR', count, findings: [...problems, ...warnings] };
  }

  return {
    status: warnings.length > 0 ? 'WARN' : 'OK',
    count,
    findings: warnings
  };
}

// Compares the mail servers with the required ones. Any other server would get
// mail that's meant for them, so that's a problem too.
function findMxProblems(records, requiredMx) {
  if (requiredMx.length === 0) {
    return [];
  }

  const required = requiredMx.map((server) => normalize(server));
  const actual = records
    .filter((record) => !isNullMx(record))
    .map(({ exchange }) => normalize(exchange));
  const missing = required.filter((server) => !actual.includes(server));
  const others = actual.filter((server) => !required.includes(server));

  const problems = [];
  if (missing.length > 0) {
    problems.push(createFinding('MX_REQUIRED_MISSING', { servers: missing }));
  }

  if (others.length > 0) {
    problems.push(createFinding('MX_OTHER_SERVERS', { servers: others }));
  }

  return problems;
}

async function checkMx(domain, resolver, { requiredMx }) {
  const records = await getMxRecords(domain, resolver);
  const count = records.length;
  const problems = findMxProblems(records, requiredMx);

  if (count === 0) {
    return {
      status: 'ERROR',
      count,
      findings: [createFinding('MX_NO_RECORDS'), ...problems]
    };
  }

  if (records.some((record) => isNullMx(record))) {
    // "No mail here" next to a real mail server is a contradiction
    // (RFC 7505, section 3)
    return count === 1
      ? {
          status: problems.length > 0 ? 'ERROR' : 'OK',
          count,
          findings: [createFinding('MX_NULL'), ...problems]
        }
      : {
          status: 'ERROR',
          count,
          findings: [createFinding('MX_NULL_NEXT_TO_OTHERS'), ...problems]
        };
  }

  const broken = [];
  let failure = null;
  for (const { exchange } of records) {
    try {
      if (!(await resolves(exchange, resolver))) {
        broken.push(exchange);
      }
    } catch (err) {
      // Go on, because another server can still have a problem. The first failure
      // is enough to say that something couldn't be checked.
      failure = failure ?? err;
    }
  }

  if (broken.length > 0) {
    problems.unshift(createFinding('MX_NO_ADDRESS', { servers: broken }));
  }

  if (failure) {
    return addFailure(failure, problems, count);
  }

  return {
    status: problems.length > 0 ? 'ERROR' : 'OK',
    count,
    findings: problems
  };
}

async function checkDmarc(domain, resolver) {
  const result = await getDmarcPolicy(domain, resolver);
  if (!result) {
    return {
      status: 'ERROR',
      count: 0,
      findings: [createFinding('DMARC_NO_RECORD')]
    };
  }

  const values = { policy: result.policy, domain: result.source };

  // Fine for a start, but it only monitors and doesn't stop any fake mail
  return result.policy === 'none'
    ? {
        status: 'WARN',
        count: 1,
        findings: [createFinding('DMARC_POLICY_NONE', values)]
      }
    : {
        status: result.problems.length > 0 ? 'WARN' : 'OK',
        count: 1,
        findings: [createFinding('DMARC_POLICY', values), ...result.problems]
      };
}

const CHECKS = { SPF: checkSpf, MX: checkMx, DMARC: checkDmarc };

// Turns an error from a check into a result
function toResult(err) {
  const { finding, code, message } = err;
  if (finding && finding.code === 'SPF_STOPPED_COUNTING') {
    return {
      status: 'OVER',
      count: STOP_COUNTING_AFTER,
      more: true,
      findings: [finding]
    };
  }

  // One of our own errors, so it's a problem we found
  if (finding) {
    return { status: 'ERROR', count: null, findings: [finding] };
  }

  // The name itself is invalid, so trying again wouldn't help
  if (code === 'EBADNAME') {
    const invalidName = createFinding('INVALID_NAME', { message });
    return { status: 'ERROR', count: null, findings: [invalidName] };
  }

  // Other errors with a code come from the DNS lookup, for example a timeout
  if (code) {
    const failed = createFinding('DNS_LOOKUP_FAILED', { error: code, message });
    return { status: 'UNKNOWN', count: null, findings: [failed] };
  }

  const unexpected = createFinding('UNEXPECTED_ERROR', { message });
  return { status: 'ERROR', count: null, findings: [unexpected] };
}

// A DNS lookup failed in the middle of a check. If we already found problems, they
// are still true, so report them together with the failure. If not, we don't know
// if the domain is fine, and checkDomain turns the error into a result.
function addFailure(err, problems, count) {
  if (problems.length === 0) {
    throw err;
  }

  return {
    status: 'ERROR',
    count,
    findings: [...problems, ...toResult(err).findings]
  };
}

// Runs every check on one domain. A failed check is a result too, so one
// problem doesn't stop the rest. Two lists of requirements are optional:
// - requiredIncludes: domains that the SPF record has to include, like
//   ['spf.example.com']
// - requiredMx: the mail servers, like ['mx1.example.com', 'mx2.example.com'].
//   All of them have to be there, and no others
//
// Returns one result per check:
// - check: SPF, MX or DMARC
// - domain: the domain that was checked
// - status: OK, WARN (works, but should be fixed), OVER, ERROR or UNKNOWN
// - count: how many SPF lookups, or MX or DMARC records. It's null if nothing
//   could be counted
// - more: true if we stopped counting, so the real number is higher
// - findings: a list of what we found, each with a code and values. See
//   findings.js for all of them. It's empty if there's nothing to say
async function checkDomain(
  domain,
  resolver,
  { requiredIncludes = [], requiredMx = [] } = {}
) {
  // That's a mistake in the calling code, so don't blame the domain for it
  if (!resolver) {
    throw new TypeError('checkDomain needs a resolver');
  }

  for (const requirement of [...requiredIncludes, ...requiredMx]) {
    if (!isDomainName(requirement)) {
      throw new TypeError(`A requirement has to be a domain: ${requirement}`);
    }
  }

  // All steps of this check have to see the same records
  const sameAnswers = rememberAnswers(resolver);

  const results = [];
  for (const [name, check] of Object.entries(CHECKS)) {
    let result;
    try {
      // Without this, something like me@example.com would seem to be a domain
      // that has no records
      if (!isDomainName(domain)) {
        throw new FindingError('INVALID_NAME', {
          message: `"${domain}" isn't a domain`
        });
      }

      result = await check(domain, sameAnswers, {
        requiredIncludes,
        requiredMx
      });
    } catch (err) {
      result = toResult(err);
    }

    results.push({ check: name, domain, ...result });
  }

  return results;
}

// 0: nothing is broken, 1: a problem was found, 3: no problem found, but not
// everything could be checked (2 is for wrong usage)
function getExitCode(statuses) {
  if (statuses.has('ERROR') || statuses.has('OVER')) {
    return 1;
  }

  return statuses.has('UNKNOWN') ? 3 : 0;
}

module.exports = { checkDomain, getExitCode };
