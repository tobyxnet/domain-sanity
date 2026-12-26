const { getDmarcPolicy } = require('./dmarc');
const { getMxRecords, isNullMx, resolves } = require('./mx');
const {
  MAX_LOOKUPS,
  MAX_VOID_LOOKUPS,
  STOP_COUNTING_AFTER,
  TooManyLookupsError,
  findNeutralDomain,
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

async function checkSpf(domain, resolver) {
  // A domain that takes no mail shouldn't send any either, because bounces
  // and replies would have nowhere to go (RFC 7505, section 4.2)
  if (await hasNullMx(domain, resolver)) {
    const record = await getSpfRecord(domain, resolver);
    if (!isDenyAll(record)) {
      return {
        status: 'ERROR',
        count: record ? sumLookups(await getSpfCosts(domain, resolver)) : null,
        details: 'NULL RECORD but SPF is not exactly v=spf1 -all'
      };
    }
  }

  const costs = await getSpfCosts(domain, resolver);
  const count = sumLookups(costs);
  if (count > MAX_LOOKUPS) {
    // Show where the lookups go, most expensive first
    const details = [...costs]
      .sort((a, b) => b.lookups - a.lookups)
      .map(({ term, lookups }) => `${term} ${lookups}`)
      .join(', ');
    return { status: 'OVER', count, details };
  }

  const voidTerms = await findVoidTerms(domain, resolver);
  const voidList = voidTerms
    .map(({ term, domain: source }) =>
      source === domain ? term : `${term} in ${source}`
    )
    .join(', ');
  if (voidTerms.length > MAX_VOID_LOOKUPS) {
    return {
      status: 'ERROR',
      count,
      details: `${voidTerms.length} terms find nothing, only ${MAX_VOID_LOOKUPS} are allowed: ${voidList}`
    };
  }

  const warnings = [];

  // Valid, but it doesn't tell servers what to do with fake mail
  const neutral = await findNeutralDomain(domain, resolver);
  if (neutral) {
    warnings.push(
      `${neutral} has no opinion on other senders, change to ~all or -all in due time`
    );
  }

  if (voidTerms.length > 0) {
    warnings.push(`finds nothing and should be removed: ${voidList}`);
  }

  return warnings.length > 0
    ? { status: 'WARN', count, details: warnings.join('; ') }
    : { status: 'OK', count };
}

async function checkMx(domain, resolver) {
  const records = await getMxRecords(domain, resolver);
  const count = records.length;

  if (count === 0) {
    return { status: 'ERROR', count, details: 'NO RECORDS' };
  }

  if (records.some((record) => isNullMx(record))) {
    // "No mail here" next to a real mail server is a contradiction
    // (RFC 7505, section 3)
    return count === 1
      ? { status: 'OK', count, details: 'NULL RECORD' }
      : { status: 'ERROR', count, details: 'NULL RECORD next to others' };
  }

  const broken = [];
  for (const { exchange } of records) {
    if (!(await resolves(exchange, resolver))) {
      broken.push(exchange);
    }
  }

  return broken.length > 0
    ? { status: 'ERROR', count, details: `no address: ${broken.join(', ')}` }
    : { status: 'OK', count };
}

async function checkDmarc(domain, resolver) {
  const result = await getDmarcPolicy(domain, resolver);
  if (!result) {
    return { status: 'ERROR', count: 0, details: 'NO RECORDS' };
  }

  const { policy, source } = result;
  const notes = [`policy is ${policy}`];
  if (source !== domain) {
    notes.push(`inherited from ${source}`);
  }

  // Fine for a start, but it only monitors and doesn't stop any fake mail
  let status = 'OK';
  if (policy === 'none') {
    status = 'WARN';
    notes.push('change to quarantine or reject in due time');
  }

  return { status, count: 1, details: notes.join(', ') };
}

const CHECKS = { SPF: checkSpf, MX: checkMx, DMARC: checkDmarc };

// Did the DNS lookup itself fail, for example with a timeout? Those errors have
// a code, and the problems we find don't. EBADNAME means the name is invalid,
// so that's a real problem.
function isLookupFailure(err) {
  return Boolean(err.code) && err.code !== 'EBADNAME';
}

// Turns an error from a check into a result
function toResult(err) {
  if (err instanceof TooManyLookupsError) {
    return {
      status: 'OVER',
      count: STOP_COUNTING_AFTER,
      more: true,
      details: err.message
    };
  }

  const status = isLookupFailure(err) ? 'UNKNOWN' : 'ERROR';
  return { status, count: null, details: err.message };
}

// Runs every check on one domain. A failed check is a result too, so one
// problem doesn't stop the rest. Returns one result per check:
// - check: SPF, MX or DMARC
// - domain: the domain that was checked
// - status: OK, WARN (works, but should be fixed), OVER, ERROR or UNKNOWN
// - count: how many SPF lookups, or MX or DMARC records. It's null if nothing
//   could be counted
// - more: true if we stopped counting, so the real number is higher
// - details: a text for people, if there's something to say
async function checkDomain(domain, resolver) {
  // That's a mistake in the calling code, so don't blame the domain for it
  if (!resolver) {
    throw new TypeError('checkDomain needs a resolver');
  }

  const results = [];
  for (const [name, check] of Object.entries(CHECKS)) {
    let result;
    try {
      result = await check(domain, resolver);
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
