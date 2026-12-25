const { getMxRecords, isNullMx, resolves } = require('./mx');
const { MAX_LOOKUPS, countSpfLookups } = require('./spf');

async function checkSpf(domain, resolver) {
  const count = await countSpfLookups(domain, resolver);
  return { status: count > MAX_LOOKUPS ? 'OVER' : 'OK', count };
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

const CHECKS = { SPF: checkSpf, MX: checkMx };

// Runs every check on one domain. Returns one result per check: the line to
// print, and whether all is well. A failed check is a result too, so one
// problem doesn't stop the rest.
async function checkDomain(domain, resolver) {
  const results = [];
  for (const [name, check] of Object.entries(CHECKS)) {
    let result;
    try {
      result = await check(domain, resolver);
    } catch (err) {
      result = { status: 'ERROR', count: '-', details: err.message };
    }

    const { status, count, details } = result;
    const columns = [status, name, count, domain];
    if (details) {
      columns.push(details);
    }

    results.push({ ok: status === 'OK', line: columns.join('\t') });
  }

  return results;
}

module.exports = { checkDomain };
