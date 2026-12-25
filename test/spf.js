const test = require('ava');
const { checkDomain } = require('../lib/check');
const { getSpfRecord, countSpfLookups } = require('../lib/spf');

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
  await t.throwsAsync(getSpfRecord('a.test', resolver), {
    message: /has 2 SPF records/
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
  await t.throwsAsync(countSpfLookups('a.test', resolver), {
    message: 'SPF loop: a.test -> b.test -> a.test'
  });
});

test('accepts 10 lookups and flags 11', async (t) => {
  const resolver = fakeResolver({
    'ten.test': [`v=spf1 ${'a '.repeat(10)}-all`],
    'eleven.test': [`v=spf1 ${'a '.repeat(11)}-all`]
  });
  t.deepEqual(await checkDomain('ten.test', resolver), {
    ok: true,
    line: 'ten.test\t10\tok'
  });
  t.deepEqual(await checkDomain('eleven.test', resolver), {
    ok: false,
    line: 'eleven.test\t11\tTOO MANY'
  });
});

test('reports an error as a result', async (t) => {
  t.deepEqual(await checkDomain('a.test', fakeResolver({})), {
    ok: false,
    line: 'a.test\t-\terror: a.test has no SPF record'
  });
});
