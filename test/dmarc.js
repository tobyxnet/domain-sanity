const test = require('ava');
const { getDmarcPolicy } = require('../lib/dmarc');

function fakeResolver(zone) {
  return {
    async resolveTxt(name) {
      if (!zone[name]) {
        const err = new Error(`ENOTFOUND ${name}`);
        err.code = 'ENOTFOUND';
        throw err;
      }

      return zone[name].map((record) => [record]);
    }
  };
}

test('reads the policy of a domain', async (t) => {
  const resolver = fakeResolver({
    '_dmarc.a.test': ['something else', 'v=DMARC1; p=Reject; sp=none']
  });
  t.deepEqual(await getDmarcPolicy('a.test', resolver), {
    policy: 'reject',
    source: 'a.test',
    problems: [{ code: 'DMARC_SUBDOMAINS_NONE', values: { domain: 'a.test' } }]
  });
});

test('a subdomain inherits sp from its parent', async (t) => {
  const resolver = fakeResolver({
    '_dmarc.a.test': ['v=DMARC1;p=none;sp=quarantine']
  });
  t.deepEqual(await getDmarcPolicy('x.y.a.test', resolver), {
    policy: 'quarantine',
    source: 'a.test',
    problems: []
  });
});

test('a subdomain inherits p when there is no sp', async (t) => {
  const resolver = fakeResolver({ '_dmarc.a.test': ['v=DMARC1; p=reject'] });
  t.deepEqual(await getDmarcPolicy('x.a.test', resolver), {
    policy: 'reject',
    source: 'a.test',
    problems: []
  });
});

test('a record of its own beats the parent', async (t) => {
  const resolver = fakeResolver({
    '_dmarc.x.a.test': ['v=DMARC1; p=none'],
    '_dmarc.a.test': ['v=DMARC1; p=reject']
  });
  t.deepEqual(await getDmarcPolicy('x.a.test', resolver), {
    policy: 'none',
    source: 'x.a.test',
    problems: []
  });
});

test('returns null without a record', async (t) => {
  t.is(await getDmarcPolicy('a.test', fakeResolver({})), null);
});

test('rejects more than one record', async (t) => {
  const resolver = fakeResolver({
    '_dmarc.a.test': ['v=DMARC1; p=none', 'v=DMARC1; p=reject']
  });
  const err = await t.throwsAsync(getDmarcPolicy('a.test', resolver));
  t.deepEqual(err.finding, {
    code: 'DMARC_MULTIPLE_RECORDS',
    values: { domain: 'a.test', count: 2 }
  });
});

test('rejects a missing or misspelled policy', async (t) => {
  for (const record of ['v=DMARC1', 'v=DMARC1; p=rejct']) {
    const resolver = fakeResolver({ '_dmarc.a.test': [record] });
    const err = await t.throwsAsync(getDmarcPolicy('a.test', resolver));
    t.deepEqual(err.finding, {
      code: 'DMARC_INVALID_POLICY',
      values: { domain: 'a.test' }
    });
  }
});
