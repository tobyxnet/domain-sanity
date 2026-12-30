const test = require('ava');
const {
  getSpfRecord,
  getSpfCosts,
  isDenyAll,
  sumLookups
} = require('../lib/spf');

async function countSpfLookups(domain, resolver) {
  return sumLookups(await getSpfCosts(domain, resolver));
}

// Answers from a plain object instead of real DNS, so the tests are fast
// and don't break when someone changes their records
function fakeResolver(zone) {
  return {
    async resolveTxt(domain) {
      if (!zone[domain]) {
        const err = new Error(`queryTxt ENOTFOUND ${domain}`);
        err.code = 'ENOTFOUND';
        throw err;
      }

      // Like real DNS: a list of records, each one a list of chunks
      return zone[domain].map((record) => [record].flat());
    }
  };
}

test('finds the SPF record among other TXT records', async (t) => {
  const resolver = fakeResolver({
    'a.test': ['some-verification=123', 'v=spf1 -all', 'v=spf10 nope']
  });
  t.is(await getSpfRecord('a.test', resolver), 'v=spf1 -all');
});

test('joins the chunks of a long record without spaces', async (t) => {
  const resolver = fakeResolver({
    'a.test': [['v=spf1 include:exam', 'ple.test -all']]
  });
  t.is(
    await getSpfRecord('a.test', resolver),
    'v=spf1 include:example.test -all'
  );
});

test('returns null for a domain that does not exist', async (t) => {
  t.is(await getSpfRecord('a.test', fakeResolver({})), null);
});

test('passes on other DNS errors', async (t) => {
  const resolver = {
    async resolveTxt() {
      throw new Error('timeout');
    }
  };
  await t.throwsAsync(getSpfRecord('a.test', resolver), { message: 'timeout' });
});

test('rejects more than one SPF record', async (t) => {
  const resolver = fakeResolver({ 'a.test': ['v=spf1 -all', 'v=spf1 ~all'] });
  const err = await t.throwsAsync(getSpfRecord('a.test', resolver));
  t.deepEqual(err.finding, {
    code: 'SPF_MULTIPLE_RECORDS',
    values: { domain: 'a.test', count: 2 }
  });
});

test('counts only the terms that cost a lookup', async (t) => {
  const resolver = fakeResolver({
    'a.test': [
      'v=spf1 a mx/24 ?ptr exists:b.test ip4:192.0.2.1 ip6:2001:db8::1 exp=c.test ~all'
    ]
  });
  t.is(await countSpfLookups('a.test', resolver), 4);
});

test('adds the lookups of included and redirected records', async (t) => {
  const resolver = fakeResolver({
    'a.test': ['v=spf1 include:b.test redirect=c.test'],
    'b.test': ['v=spf1 a mx -all'],
    'c.test': ['v=spf1 a -all']
  });
  // 2 for include and redirect, 2 inside b.test, 1 inside c.test
  t.is(await countSpfLookups('a.test', resolver), 5);
});

test('ignores a redirect next to an all', async (t) => {
  const resolver = fakeResolver({ 'a.test': ['v=spf1 redirect=b.test -all'] });
  t.is(await countSpfLookups('a.test', resolver), 0);
});

test('does not count terms after an all', async (t) => {
  const resolver = fakeResolver({
    'a.test': ['v=spf1 mx -all include:b.test a'],
    'b.test': ['v=spf1 a -all']
  });
  t.is(await countSpfLookups('a.test', resolver), 1);
});

test('only the first all decides', async (t) => {
  const resolver = fakeResolver({ 'a.test': ['v=spf1 mx -all +all'] });
  t.is(await countSpfLookups('a.test', resolver), 1);
});

test('rejects an invalid term even after an all', async (t) => {
  const resolver = fakeResolver({ 'a.test': ['v=spf1 -all includ:b.test'] });
  const err = await t.throwsAsync(countSpfLookups('a.test', resolver));
  t.deepEqual(err.finding, {
    code: 'SPF_INVALID_TERM',
    values: { domain: 'a.test', term: 'includ:b.test' }
  });
});

// They look like a space, but servers see one long term that makes no sense. The
// characters are a tab, a line break and a non-breaking space.
for (const [name, char] of [
  ['tab', '\t'],
  ['line break', '\n'],
  ['non-breaking space', '\u00A0']
]) {
  test(`rejects a ${name} between two terms`, async (t) => {
    for (const first of ['ip4:192.0.2.1', 'foo=bar']) {
      const resolver = fakeResolver({
        'a.test': [`v=spf1 ${first}${char}mx -all`]
      });
      const err = await t.throwsAsync(countSpfLookups('a.test', resolver));
      t.deepEqual(err.finding, {
        code: 'SPF_INVALID_TERM',
        values: { domain: 'a.test', term: `${first}${char}mx` }
      });
    }
  });

  test(`does not accept a ${name} after v=spf1`, async (t) => {
    const resolver = fakeResolver({ 'a.test': [`v=spf1${char}-all`] });
    t.is(await getSpfRecord('a.test', resolver), null);
  });

  test(`a ${name} is not part of a plain -all`, (t) => {
    t.false(isDenyAll(`v=spf1 ${char}-all`));
    t.false(isDenyAll(`v=spf1 -all${char}`));
  });
}

test('accepts several spaces, also at the end', async (t) => {
  const resolver = fakeResolver({ 'a.test': ['v=spf1  mx   -all  '] });
  t.is(await countSpfLookups('a.test', resolver), 1);
  t.true(isDenyAll('v=spf1  -all  '));
});

test('counts an include with a macro without following it', async (t) => {
  const resolver = fakeResolver({
    'a.test': ['v=spf1 include:%{i}.b.test -all']
  });
  t.is(await countSpfLookups('a.test', resolver), 1);
});

test('stops at an include loop', async (t) => {
  const resolver = fakeResolver({
    'a.test': ['v=spf1 include:b.test -all'],
    'b.test': ['v=spf1 include:a.test -all']
  });
  const err = await t.throwsAsync(countSpfLookups('a.test', resolver));
  t.deepEqual(err.finding, {
    code: 'SPF_LOOP',
    values: { domains: ['a.test', 'b.test', 'a.test'] }
  });
});

test('shows what each term costs, nested lookups included', async (t) => {
  const resolver = fakeResolver({
    'a.test': ['v=spf1 ?mx include:B.test ip4:192.0.2.1 ~all'],
    'b.test': ['v=spf1 include:c.test a -all'],
    'c.test': ['v=spf1 mx -all']
  });
  t.deepEqual(await getSpfCosts('a.test', resolver), [
    { term: 'mx', lookups: 1 },
    { term: 'include:b.test', lookups: 4 }
  ]);
});
