const test = require('ava');
const { checkDomain, getExitCode } = require('../lib/check');

// Answers from plain objects instead of real DNS. A name that's missing
// behaves like a domain that doesn't exist.
function fakeResolver({ txt = {}, mx = {}, a = {}, aaaa = {} }) {
  const lookup = (zone) => async (name) => {
    if (!zone[name]) {
      const err = new Error(`ENOTFOUND ${name}`);
      err.code = 'ENOTFOUND';
      throw err;
    }

    return zone[name];
  };

  return {
    resolveTxt: lookup(txt),
    resolveMx: lookup(mx),
    resolve4: lookup(a),
    resolve6: lookup(aaaa)
  };
}

// Runs all checks on a.test and returns the result of one of them, without the
// check's name and the domain, because those are the same in every test
async function check(name, zones) {
  const results = await checkDomain('a.test', fakeResolver(zones));
  const { check, domain, ...rest } = results.find(
    (result) => result.check === name
  );
  return rest;
}

const server = (exchange, priority = 10) => ({ exchange, priority });

// So other projects can use the checks with their own resolver, even on a Node
// version that our tangerine and undici don't support
test('the checks do not load a resolver themselves', (t) => {
  t.false(require.resolve('tangerine') in require.cache);
});

test('a forgotten resolver is not reported as a domain problem', async (t) => {
  await t.throwsAsync(checkDomain('a.test'), {
    message: 'checkDomain needs a resolver'
  });
});

test('returns one result per check, with its name and the domain', async (t) => {
  const zones = {
    mx: { 'a.test': [server('good.test')] },
    a: { 'good.test': ['192.0.2.1'] },
    txt: { 'a.test': [['v=spf1 mx -all']] }
  };
  t.deepEqual(await checkDomain('a.test', fakeResolver(zones)), [
    { check: 'SPF', domain: 'a.test', status: 'OK', count: 1 },
    { check: 'MX', domain: 'a.test', status: 'OK', count: 1 },
    {
      check: 'DMARC',
      domain: 'a.test',
      status: 'ERROR',
      count: 0,
      details: 'NO RECORDS'
    }
  ]);
});

test('SPF: accepts 10 lookups and flags 11', async (t) => {
  const spf = (count) => ({
    a: { 'a.test': ['192.0.2.1'] },
    txt: { 'a.test': [[`v=spf1 ${'a '.repeat(count)}-all`]] }
  });
  t.deepEqual(await check('SPF', spf(10)), {
    status: 'OK',
    count: 10
  });
  t.deepEqual(await check('SPF', spf(11)), {
    status: 'OVER',
    count: 11,
    details: `${'a 1, '.repeat(10)}a 1`
  });
});

test('SPF: shows the most expensive terms first when over', async (t) => {
  const zones = {
    txt: {
      'a.test': [['v=spf1 mx include:small.test include:big.test -all']],
      'small.test': [['v=spf1 a a -all']],
      'big.test': [[`v=spf1 ${'a '.repeat(8)}-all`]]
    }
  };
  t.deepEqual(await check('SPF', zones), {
    status: 'OVER',
    count: 13,
    details: 'include:big.test 9, include:small.test 3, mx 1'
  });
});

// Every record includes two new ones, without end and without a loop
function endlessResolver(mx = {}) {
  const resolver = fakeResolver({ mx });
  resolver.queries = 0;
  resolver.resolveTxt = async (name) => {
    resolver.queries += 1;
    return [[`v=spf1 include:a.${name} include:b.${name} -all`]];
  };

  return resolver;
}

test('SPF: stops counting when the includes never end', async (t) => {
  const expected = {
    check: 'SPF',
    domain: 'a.test',
    status: 'OVER',
    count: 50,
    more: true,
    details: 'stopped counting'
  };

  const resolver = endlessResolver();
  const [spf] = await checkDomain('a.test', resolver);
  t.deepEqual(spf, expected);
  // 51 for SPF, and a few for DMARC
  t.true(resolver.queries < 60);

  const [withNullMx] = await checkDomain(
    'a.test',
    endlessResolver({ 'a.test': [server('.', 0)] })
  );
  t.deepEqual(withNullMx, expected);
});

test('SPF: reports a missing record', async (t) => {
  t.deepEqual(await check('SPF', {}), {
    status: 'ERROR',
    count: null,
    details: 'a.test has no SPF record'
  });
});

test('SPF: rejects +all', async (t) => {
  const zones = { txt: { 'a.test': [['v=spf1 +all']] } };
  t.deepEqual(await check('SPF', zones), {
    status: 'ERROR',
    count: null,
    details: '+all lets anyone send as a.test'
  });
});

test('SPF: rejects all without a sign', async (t) => {
  const zones = { txt: { 'a.test': [['v=spf1 all']] } };
  t.deepEqual(await check('SPF', zones), {
    status: 'ERROR',
    count: null,
    details: '+all lets anyone send as a.test'
  });
});

test('SPF: rejects +all in an included record', async (t) => {
  const zones = {
    txt: {
      'a.test': [['v=spf1 include:open.test -all']],
      'open.test': [['v=spf1 +all']]
    }
  };
  t.deepEqual(await check('SPF', zones), {
    status: 'ERROR',
    count: null,
    details: '+all lets anyone send as open.test'
  });
});

test('SPF: rejects a term that matches every address', async (t) => {
  for (const term of [
    'ip4:0.0.0.0/0',
    'ip6:::/0',
    'a/0',
    'mx//0',
    'a:b.test/0//64'
  ]) {
    const zones = { txt: { 'a.test': [[`v=spf1 ${term} -all`]] } };
    t.deepEqual(await check('SPF', zones), {
      status: 'ERROR',
      count: null,
      details: `${term} lets anyone send as a.test`
    });
  }
});

test('SPF: accepts such a term if it lets nobody in', async (t) => {
  // The first one rejects, and the second one is never used
  for (const record of [
    'v=spf1 -ip4:0.0.0.0/0 -all',
    'v=spf1 -all ip4:0.0.0.0/0'
  ]) {
    const zones = { txt: { 'a.test': [[record]] } };
    t.deepEqual(await check('SPF', zones), { status: 'OK', count: 0 });
  }
});

test('SPF: rejects an unknown mechanism', async (t) => {
  const zones = { txt: { 'a.test': [['v=spf1 includ:b.test -all']] } };
  t.deepEqual(await check('SPF', zones), {
    status: 'ERROR',
    count: null,
    details: 'a.test contains an invalid SPF term: includ:b.test'
  });
});

test('SPF: ignores an unknown modifier', async (t) => {
  const zones = { txt: { 'a.test': [['v=spf1 foo=bar -all']] } };
  t.deepEqual(await check('SPF', zones), {
    status: 'OK',
    count: 0
  });
});

test('SPF: ignores modifiers that are named like a mechanism', async (t) => {
  for (const term of ['include=b.test', 'a=b.test', 'all=b.test']) {
    const zones = { txt: { 'a.test': [[`v=spf1 ${term} -all`]] } };
    t.deepEqual(await check('SPF', zones), { status: 'OK', count: 0 });
  }
});

const neutral =
  'a.test has no opinion on other senders, change to ~all or -all in due time';

test('SPF: warns about ?all or no all', async (t) => {
  for (const record of ['v=spf1 mx ?all', 'v=spf1 mx']) {
    const zones = {
      mx: { 'a.test': [server('good.test')] },
      txt: { 'a.test': [[record]] }
    };
    t.deepEqual(await check('SPF', zones), {
      status: 'WARN',
      count: 1,
      details: neutral
    });
  }
});

test('SPF: a redirect leaves the opinion to the other record', async (t) => {
  const zones = (record) => ({
    txt: { 'a.test': [['v=spf1 redirect=b.test']], 'b.test': [[record]] }
  });
  t.deepEqual(await check('SPF', zones('v=spf1 ~all')), {
    status: 'OK',
    count: 1
  });
  t.deepEqual(await check('SPF', zones('v=spf1 ?all')), {
    status: 'WARN',
    count: 1,
    details: neutral.replace('a.test', 'b.test')
  });
});

test('SPF: does not warn about an included ?all', async (t) => {
  const zones = {
    txt: {
      'a.test': [['v=spf1 include:b.test -all']],
      'b.test': [['v=spf1 ?all']]
    }
  };
  t.deepEqual(await check('SPF', zones), {
    status: 'OK',
    count: 1
  });
});

// Records whose terms lead to gone1.test, gone2.test and so on, which don't exist
const gone = (count) =>
  Array.from({ length: count }, (_, i) => `a:gone${i + 1}.test`);

test('SPF: warns about up to 2 terms that find nothing', async (t) => {
  for (const [record, terms] of [
    ['a:gone1.test', 'a:gone1.test'],
    ['a:gone1.test/24 exists:gone2.test', 'a:gone1.test/24, exists:gone2.test'],
    ['a mx', 'a, mx']
  ]) {
    const zones = { txt: { 'a.test': [[`v=spf1 ${record} -all`]] } };
    t.deepEqual(await check('SPF', zones), {
      status: 'WARN',
      count: record.split(' ').length,
      details: `finds nothing and should be removed: ${terms}`
    });
  }
});

test('SPF: rejects more than 2 terms that find nothing', async (t) => {
  const zones = {
    txt: { 'a.test': [[`v=spf1 ${gone(3).join(' ')} -all`]] }
  };
  t.deepEqual(await check('SPF', zones), {
    status: 'ERROR',
    count: 3,
    details: `3 terms find nothing, only 2 are allowed: ${gone(3).join(', ')}`
  });
});

test('SPF: names the included record with a term that finds nothing', async (t) => {
  const zones = {
    txt: {
      'a.test': [['v=spf1 include:b.test -all']],
      'b.test': [['v=spf1 a:gone1.test -all']]
    }
  };
  t.deepEqual(await check('SPF', zones), {
    status: 'WARN',
    count: 2,
    details: 'finds nothing and should be removed: a:gone1.test in b.test'
  });
});

test('SPF: does not warn about terms that find something', async (t) => {
  const zones = {
    a: { 'four.test': ['192.0.2.1'] },
    aaaa: { 'six.test': ['2001:db8::1'] },
    mx: { 'mail.test': [server('four.test')] },
    txt: {
      'a.test': [['v=spf1 a:four.test a:six.test mx:mail.test/24 -all']]
    }
  };
  t.deepEqual(await check('SPF', zones), { status: 'OK', count: 3 });
});

test('SPF: skips terms that are unused or depend on the sender', async (t) => {
  const zones = {
    txt: { 'a.test': [['v=spf1 exists:%{i}.b.test ptr -all a:gone1.test']] }
  };
  t.deepEqual(await check('SPF', zones), { status: 'OK', count: 2 });
});

test('SPF: a failed lookup is not the same as finding nothing', async (t) => {
  const resolver = fakeResolver({
    txt: { 'a.test': [['v=spf1 a:b.test -all']] }
  });
  resolver.resolve4 = brokenResolver('ETIMEOUT').resolve4;
  const [spf] = await checkDomain('a.test', resolver);
  t.is(spf.status, 'UNKNOWN');
});

test('SPF: shows several warnings at once', async (t) => {
  const zones = { txt: { 'a.test': [['v=spf1 a:gone1.test ?all']] } };
  t.deepEqual(await check('SPF', zones), {
    status: 'WARN',
    count: 1,
    details: `${neutral}; finds nothing and should be removed: a:gone1.test`
  });
});

const conflict = 'NULL RECORD but SPF is not exactly v=spf1 -all';
const nullMx = { 'a.test': [server('.', 0)] };

test('SPF: accepts exactly -all with a null MX record', async (t) => {
  const zones = { mx: nullMx, txt: { 'a.test': [['v=spf1 -all']] } };
  t.deepEqual(await check('SPF', zones), {
    status: 'OK',
    count: 0
  });
});

test('SPF: rejects anything else with a null MX record', async (t) => {
  const zones = (record) => ({
    mx: nullMx,
    txt: { 'a.test': [[record]] }
  });
  t.deepEqual(await check('SPF', zones('v=spf1 ~all')), {
    status: 'ERROR',
    count: 0,
    details: conflict
  });
  t.deepEqual(await check('SPF', zones('v=spf1 a -all')), {
    status: 'ERROR',
    count: 1,
    details: conflict
  });
});

test('SPF: rejects a missing record with a null MX record', async (t) => {
  t.deepEqual(await check('SPF', { mx: nullMx }), {
    status: 'ERROR',
    count: null,
    details: conflict
  });
});

test('SPF: accepts -all with real mail servers', async (t) => {
  const zones = {
    mx: { 'a.test': [server('good.test')] },
    txt: { 'a.test': [['v=spf1 -all']] }
  };
  t.deepEqual(await check('SPF', zones), {
    status: 'OK',
    count: 0
  });
});

test('MX: accepts servers with an IPv4 or IPv6 address', async (t) => {
  const zones = {
    mx: { 'a.test': [server('four.test'), server('six.test')] },
    a: { 'four.test': ['192.0.2.1'] },
    aaaa: { 'six.test': ['2001:db8::1'] }
  };
  t.deepEqual(await check('MX', zones), {
    status: 'OK',
    count: 2
  });
});

test('MX: names the servers without an address', async (t) => {
  const zones = {
    mx: { 'a.test': [server('good.test'), server('gone.test')] },
    a: { 'good.test': ['192.0.2.1'] }
  };
  t.deepEqual(await check('MX', zones), {
    status: 'ERROR',
    count: 2,
    details: 'no address: gone.test'
  });
});

test('MX: accepts a null record', async (t) => {
  t.deepEqual(await check('MX', { mx: { 'a.test': [server('.', 0)] } }), {
    status: 'OK',
    count: 1,
    details: 'NULL RECORD'
  });
});

test('MX: rejects a null record next to a real one', async (t) => {
  const zones = {
    mx: { 'a.test': [server('.', 0), server('good.test')] },
    a: { 'good.test': ['192.0.2.1'] }
  };
  t.deepEqual(await check('MX', zones), {
    status: 'ERROR',
    count: 2,
    details: 'NULL RECORD next to others'
  });
});

test('MX: rejects a domain without records', async (t) => {
  t.deepEqual(await check('MX', {}), {
    status: 'ERROR',
    count: 0,
    details: 'NO RECORDS'
  });
});

test('DMARC: accepts reject and shows the policy', async (t) => {
  const zones = { txt: { '_dmarc.a.test': [['v=DMARC1; p=reject']] } };
  t.deepEqual(await check('DMARC', zones), {
    status: 'OK',
    count: 1,
    details: 'policy is reject'
  });
});

test('DMARC: warns about none', async (t) => {
  const zones = { txt: { '_dmarc.a.test': [['v=DMARC1; p=none']] } };
  t.deepEqual(await check('DMARC', zones), {
    status: 'WARN',
    count: 1,
    details: 'policy is none, change to quarantine or reject in due time'
  });
});

test('DMARC: rejects a missing record', async (t) => {
  t.deepEqual(await check('DMARC', {}), {
    status: 'ERROR',
    count: 0,
    details: 'NO RECORDS'
  });
});

function brokenResolver(code) {
  const fail = async () => {
    const err = new Error(`query ${code}`);
    err.code = code;
    throw err;
  };

  return { resolveTxt: fail, resolveMx: fail, resolve4: fail, resolve6: fail };
}

test('a failed DNS lookup is UNKNOWN, not an ERROR', async (t) => {
  for (const code of ['ETIMEOUT', 'ESERVFAIL']) {
    const results = await checkDomain('a.test', brokenResolver(code));
    t.deepEqual(
      results,
      ['SPF', 'MX', 'DMARC'].map((name) => ({
        check: name,
        domain: 'a.test',
        status: 'UNKNOWN',
        count: null,
        details: `query ${code}`
      }))
    );
  }
});

test('an invalid name is an ERROR', async (t) => {
  const results = await checkDomain('a..test', brokenResolver('EBADNAME'));
  t.true(results.every((result) => result.status === 'ERROR'));
});

test('the exit code puts real problems first', (t) => {
  t.is(getExitCode(new Set(['OK'])), 0);
  t.is(getExitCode(new Set(['OK', 'WARN'])), 0);
  t.is(getExitCode(new Set(['OK', 'ERROR'])), 1);
  t.is(getExitCode(new Set(['OK', 'OVER'])), 1);
  t.is(getExitCode(new Set(['OK', 'UNKNOWN'])), 3);
  t.is(getExitCode(new Set(['WARN', 'UNKNOWN'])), 3);
  t.is(getExitCode(new Set(['UNKNOWN', 'ERROR'])), 1);
});
