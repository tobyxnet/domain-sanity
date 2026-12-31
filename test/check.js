const test = require('ava');
const { checkDomain, getExitCode } = require('../lib/check');
const { formatLine } = require('../lib/format');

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
async function check(name, zones, options) {
  const results = await checkDomain('a.test', fakeResolver(zones), options);
  const result = results.find((result) => result.check === name);

  // Our texts can change, so no test compares them. But each one has to fit the
  // values it gets.
  if (/undefined|\[object/.test(formatLine(result))) {
    throw new Error(`Text and values don't match: ${formatLine(result)}`);
  }

  const { check, domain, ...rest } = result;
  return rest;
}

const server = (exchange, priority = 10) => ({ exchange, priority });

// So other projects can use the checks with their own resolver, even on a Node
// version that our tangerine and undici don't support
test('the checks do not load a resolver themselves', (t) => {
  t.false(require.resolve('tangerine') in require.cache);
});

// What other projects get with require('domain-sanity')
test('the package gives access to checkDomain', (t) => {
  t.is(require('..').checkDomain, checkDomain);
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
    { check: 'SPF', domain: 'a.test', status: 'OK', count: 1, findings: [] },
    { check: 'MX', domain: 'a.test', status: 'OK', count: 1, findings: [] },
    {
      check: 'DMARC',
      domain: 'a.test',
      status: 'ERROR',
      count: 0,
      findings: [{ code: 'DMARC_NO_RECORD', values: {} }]
    }
  ]);
});

// A hostile DNS server can answer differently each time. The first record is
// harmless, and the later ones would lead us around in circles.
test('does not get stuck when a record changes during the check', async (t) => {
  let lookups = 0;
  const resolver = {
    ...fakeResolver({}),
    async resolveTxt(name) {
      lookups += 1;
      // Without this, a broken check would run forever
      if (lookups > 100) {
        throw new Error('too many lookups');
      }

      return name === 'a.test' && lookups === 1
        ? [['v=spf1 -all']]
        : [['v=spf1 include:a.test -all']];
    }
  };
  const [spf] = await checkDomain('a.test', resolver);
  t.is(spf.status, 'OK');
  t.is(spf.count, 0);
});

test('looks up each name only once per check', async (t) => {
  const asked = [];
  const zones = fakeResolver({
    txt: {
      'a.test': [['v=spf1 include:b.test include:B.test. mx ~all']],
      'b.test': [['v=spf1 a:gone.test ~all']]
    },
    mx: { 'a.test': [server('good.test')] },
    a: { 'good.test': ['192.0.2.1'] }
  });
  const resolver = {};
  for (const method of Object.keys(zones)) {
    resolver[method] = (name) => {
      asked.push(`${method} ${name}`);
      return zones[method](name);
    };
  }

  await checkDomain('a.test', resolver);
  t.true(asked.includes('resolve4 gone.test'));
  t.deepEqual(asked, [...new Set(asked)]);

  // The next check starts fresh, so it notices when a record was changed
  const before = asked.length;
  await checkDomain('a.test', resolver);
  t.is(asked.length, before * 2);
});

test('SPF: accepts 10 lookups and flags 11', async (t) => {
  const spf = (count) => ({
    a: { 'a.test': ['192.0.2.1'] },
    txt: { 'a.test': [[`v=spf1 ${'a '.repeat(count)}-all`]] }
  });
  t.deepEqual(await check('SPF', spf(10)), {
    status: 'OK',
    count: 10,
    findings: []
  });
  t.deepEqual(await check('SPF', spf(11)), {
    status: 'OVER',
    count: 11,
    findings: [
      {
        code: 'SPF_TOO_MANY_LOOKUPS',
        values: {
          limit: 10,
          costs: Array.from({ length: 11 }, () => ({ term: 'a', lookups: 1 }))
        }
      }
    ]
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
    findings: [
      {
        code: 'SPF_TOO_MANY_LOOKUPS',
        values: {
          limit: 10,
          costs: [
            { term: 'include:big.test', lookups: 9 },
            { term: 'include:small.test', lookups: 3 },
            { term: 'mx', lookups: 1 }
          ]
        }
      }
    ]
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
    findings: [{ code: 'SPF_STOPPED_COUNTING', values: {} }]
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
    findings: [{ code: 'SPF_NO_RECORD', values: { domain: 'a.test' } }]
  });
});

test('SPF: rejects +all', async (t) => {
  const zones = { txt: { 'a.test': [['v=spf1 +all']] } };
  t.deepEqual(await check('SPF', zones), {
    status: 'ERROR',
    count: null,
    findings: [
      {
        code: 'SPF_OPEN_TO_EVERYONE',
        values: { domain: 'a.test', term: '+all' }
      }
    ]
  });
});

test('SPF: rejects all without a sign', async (t) => {
  const zones = { txt: { 'a.test': [['v=spf1 all']] } };
  t.deepEqual(await check('SPF', zones), {
    status: 'ERROR',
    count: null,
    findings: [
      {
        code: 'SPF_OPEN_TO_EVERYONE',
        values: { domain: 'a.test', term: '+all' }
      }
    ]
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
    findings: [
      {
        code: 'SPF_OPEN_TO_EVERYONE',
        values: { domain: 'open.test', term: '+all' }
      }
    ]
  });
});

test('SPF: accepts +all behind an include that lets nobody in', async (t) => {
  // The sign decides what happens when the other record says yes. That also
  // goes for everything the other record includes.
  for (const sign of ['-', '~']) {
    for (const [target, count] of [
      ['open.test', 1],
      ['nested.test', 2]
    ]) {
      const zones = {
        txt: {
          'a.test': [[`v=spf1 ${sign}include:${target} -all`]],
          'nested.test': [['v=spf1 include:open.test -all']],
          'open.test': [['v=spf1 +all']]
        }
      };
      t.deepEqual(await check('SPF', zones), {
        status: 'OK',
        count,
        findings: []
      });
    }
  }
});

test('SPF: warns about a term that gives no opinion on anyone', async (t) => {
  // These match every sender (the last one every IPv4 sender), so the -all after
  // them is never reached
  for (const [term, count] of [
    ['?include:open.test', 1],
    ['?include:nested.test', 2],
    ['?ip4:0.0.0.0/0', 0]
  ]) {
    const zones = {
      txt: {
        'a.test': [[`v=spf1 ${term} -all`]],
        'nested.test': [['v=spf1 include:open.test -all']],
        'open.test': [['v=spf1 +all']]
      }
    };
    t.deepEqual(await check('SPF', zones), {
      status: 'WARN',
      count,
      findings: [
        { code: 'SPF_NEUTRAL_TERM', values: { domain: 'a.test', term } }
      ]
    });
  }
});

test('SPF: finds such a term behind a redirect', async (t) => {
  const zones = {
    txt: {
      'a.test': [['v=spf1 redirect=b.test']],
      'b.test': [['v=spf1 ?include:c.test -all']],
      'c.test': [['v=spf1 redirect=open.test']],
      'open.test': [['v=spf1 +all']]
    }
  };
  const { status, findings } = await check('SPF', zones);
  t.is(status, 'WARN');
  t.deepEqual(findings, [
    {
      code: 'SPF_NEUTRAL_TERM',
      values: { domain: 'b.test', term: '?include:c.test' }
    }
  ]);
});

test('SPF: accepts a ? in front of something that does not match everyone', async (t) => {
  // In the second one, b.test only matches everyone after it already said no
  for (const record of ['v=spf1 ip4:192.0.2.1 -all', 'v=spf1 -all +all']) {
    const zones = {
      txt: {
        'a.test': [['v=spf1 ?include:b.test -all']],
        'b.test': [[record]]
      }
    };
    t.deepEqual(await check('SPF', zones), {
      status: 'OK',
      count: 1,
      findings: []
    });
  }
});

test('SPF: finds +all behind both kinds of include', async (t) => {
  const zones = {
    txt: {
      'a.test': [['v=spf1 -include:open.test redirect=b.test']],
      'b.test': [['v=spf1 include:open.test -all']],
      'open.test': [['v=spf1 +all']]
    }
  };
  const { findings } = await check('SPF', zones);
  t.deepEqual(findings, [
    {
      code: 'SPF_OPEN_TO_EVERYONE',
      values: { domain: 'open.test', term: '+all' }
    }
  ]);
});

test('SPF: rejects a repeated redirect or exp', async (t) => {
  for (const [name, terms] of [
    ['redirect', 'redirect=b.test redirect=b.test'],
    ['redirect', 'redirect=b.test -all redirect=c.test'],
    ['exp', 'exp=b.test exp=c.test -all']
  ]) {
    const zones = {
      txt: { 'a.test': [[`v=spf1 ${terms}`]], 'b.test': [['v=spf1 -all']] }
    };
    t.deepEqual(await check('SPF', zones), {
      status: 'ERROR',
      count: null,
      findings: [
        { code: 'SPF_REPEATED_MODIFIER', values: { domain: 'a.test', name } }
      ]
    });
  }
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
      findings: [
        { code: 'SPF_OPEN_TO_EVERYONE', values: { domain: 'a.test', term } }
      ]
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
    t.deepEqual(await check('SPF', zones), {
      status: 'OK',
      count: 0,
      findings: []
    });
  }
});

test('SPF: rejects an unknown mechanism', async (t) => {
  const zones = { txt: { 'a.test': [['v=spf1 includ:b.test -all']] } };
  t.deepEqual(await check('SPF', zones), {
    status: 'ERROR',
    count: null,
    findings: [
      {
        code: 'SPF_INVALID_TERM',
        values: { domain: 'a.test', term: 'includ:b.test' }
      }
    ]
  });
});

test('SPF: ignores an unknown modifier', async (t) => {
  const zones = { txt: { 'a.test': [['v=spf1 foo=bar -all']] } };
  t.deepEqual(await check('SPF', zones), {
    status: 'OK',
    count: 0,
    findings: []
  });
});

test('SPF: ignores modifiers that are named like a mechanism', async (t) => {
  for (const term of ['include=b.test', 'a=b.test', 'all=b.test']) {
    const zones = { txt: { 'a.test': [[`v=spf1 ${term} -all`]] } };
    t.deepEqual(await check('SPF', zones), {
      status: 'OK',
      count: 0,
      findings: []
    });
  }
});

const neutral = (domain) => ({ code: 'SPF_NEUTRAL', values: { domain } });

test('SPF: warns about ?all or no all', async (t) => {
  for (const record of ['v=spf1 mx ?all', 'v=spf1 mx']) {
    const zones = {
      mx: { 'a.test': [server('good.test')] },
      txt: { 'a.test': [[record]] }
    };
    t.deepEqual(await check('SPF', zones), {
      status: 'WARN',
      count: 1,
      findings: [neutral('a.test')]
    });
  }
});

test('SPF: a redirect leaves the opinion to the other record', async (t) => {
  const zones = (record) => ({
    txt: { 'a.test': [['v=spf1 redirect=b.test']], 'b.test': [[record]] }
  });
  t.deepEqual(await check('SPF', zones('v=spf1 ~all')), {
    status: 'OK',
    count: 1,
    findings: []
  });
  t.deepEqual(await check('SPF', zones('v=spf1 ?all')), {
    status: 'WARN',
    count: 1,
    findings: [neutral('b.test')]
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
    count: 1,
    findings: []
  });
});

// Records whose terms lead to gone1.test, gone2.test and so on, which don't exist
const gone = (count) =>
  Array.from({ length: count }, (_, i) => `a:gone${i + 1}.test`);

test('SPF: warns about up to 2 terms that find nothing', async (t) => {
  for (const [record, terms] of [
    ['a:gone1.test', ['a:gone1.test']],
    [
      'a:gone1.test/24 exists:gone2.test',
      ['a:gone1.test/24', 'exists:gone2.test']
    ],
    ['a mx', ['a', 'mx']]
  ]) {
    const zones = { txt: { 'a.test': [[`v=spf1 ${record} -all`]] } };
    t.deepEqual(await check('SPF', zones), {
      status: 'WARN',
      count: record.split(' ').length,
      findings: [
        {
          code: 'SPF_VOID_LOOKUPS',
          values: { terms: terms.map((term) => ({ term, domain: 'a.test' })) }
        }
      ]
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
    findings: [
      {
        code: 'SPF_TOO_MANY_VOID_LOOKUPS',
        values: {
          limit: 2,
          terms: gone(3).map((term) => ({ term, domain: 'a.test' }))
        }
      }
    ]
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
    findings: [
      {
        code: 'SPF_VOID_LOOKUPS',
        values: { terms: [{ term: 'a:gone1.test', domain: 'b.test' }] }
      }
    ]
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
  t.deepEqual(await check('SPF', zones), {
    status: 'OK',
    count: 3,
    findings: []
  });
});

test('SPF: skips terms that are unused or depend on the sender', async (t) => {
  const zones = {
    txt: { 'a.test': [['v=spf1 exists:%{i}.b.test ptr -all a:gone1.test']] }
  };
  t.deepEqual(await check('SPF', zones), {
    status: 'OK',
    count: 2,
    findings: []
  });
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
    findings: [
      neutral('a.test'),
      {
        code: 'SPF_VOID_LOOKUPS',
        values: { terms: [{ term: 'a:gone1.test', domain: 'a.test' }] }
      }
    ]
  });
});

// Requires include:need.test. Both records lead to servers that exist.
const checkRequired = (record) =>
  check(
    'SPF',
    {
      txt: {
        'a.test': [[record]],
        'need.test': [['v=spf1 ip4:192.0.2.1 -all']],
        // Real DNS ignores the dot at the end, our pretend one doesn't
        'need.test.': [['v=spf1 ip4:192.0.2.1 -all']],
        'nested.test': [['v=spf1 include:need.test -all']]
      }
    },
    { requiredIncludes: ['need.test'] }
  );

test('SPF: accepts a required include that works', async (t) => {
  for (const [record, count] of [
    ['v=spf1 include:need.test -all', 1],
    ['v=spf1 include:NEED.test. -all', 1],
    ['v=spf1 include:nested.test -all', 2],
    ['v=spf1 redirect=nested.test', 2]
  ]) {
    t.deepEqual(await checkRequired(record), {
      status: 'OK',
      count,
      findings: []
    });
  }
});

test('SPF: reports a required include that is missing', async (t) => {
  for (const record of ['v=spf1 -all', 'v=spf1 include=need.test -all']) {
    t.deepEqual(await checkRequired(record), {
      status: 'ERROR',
      count: 0,
      findings: [
        {
          code: 'SPF_REQUIRED_INCLUDE_MISSING',
          values: { domain: 'a.test', include: 'need.test' }
        }
      ]
    });
  }
});

test('SPF: reports a required include after an all', async (t) => {
  t.deepEqual(await checkRequired('v=spf1 -all include:need.test'), {
    status: 'ERROR',
    count: 0,
    findings: [
      {
        code: 'SPF_REQUIRED_INCLUDE_UNUSED',
        values: { domain: 'a.test', include: 'need.test' }
      }
    ]
  });
});

test('SPF: reports a required include that does not accept', async (t) => {
  for (const sign of ['-', '~', '?']) {
    t.deepEqual(await checkRequired(`v=spf1 ${sign}include:need.test -all`), {
      status: 'ERROR',
      count: 1,
      findings: [
        {
          code: 'SPF_REQUIRED_INCLUDE_WRONG_SIGN',
          values: { domain: 'a.test', include: 'need.test', sign }
        }
      ]
    });
  }
});

test('SPF: a required include inside a rejected one does not work', async (t) => {
  const { findings } = await checkRequired('v=spf1 -include:nested.test -all');
  t.is(findings[0].code, 'SPF_REQUIRED_INCLUDE_MISSING');
});

test('SPF: reports a missing include next to other problems', async (t) => {
  const { status, findings } = await checkRequired('v=spf1 a:gone1.test ?all');
  t.is(status, 'ERROR');
  t.deepEqual(
    findings.map(({ code }) => code),
    ['SPF_REQUIRED_INCLUDE_MISSING', 'SPF_NEUTRAL', 'SPF_VOID_LOOKUPS']
  );

  const over = await checkRequired(`v=spf1 ${'a '.repeat(11)}-all`);
  t.is(over.status, 'OVER');
  t.is(over.findings[1].code, 'SPF_REQUIRED_INCLUDE_MISSING');
});

test('a requirement has to be a domain', async (t) => {
  for (const options of [
    { requiredIncludes: ['include:need.test'] },
    { requiredIncludes: ['%{d}.test'] },
    { requiredMx: ['10 mx.test'] },
    { requiredMx: ['192.0.2.1'] }
  ]) {
    await t.throwsAsync(checkDomain('a.test', fakeResolver({}), options), {
      instanceOf: TypeError
    });
  }
});

const conflict = { code: 'SPF_CONFLICTS_WITH_NULL_MX', values: {} };
const nullMx = { 'a.test': [server('.', 0)] };

test('SPF: accepts exactly -all with a null MX record', async (t) => {
  const zones = { mx: nullMx, txt: { 'a.test': [['v=spf1 -all']] } };
  t.deepEqual(await check('SPF', zones), {
    status: 'OK',
    count: 0,
    findings: []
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
    findings: [conflict]
  });
  t.deepEqual(await check('SPF', zones('v=spf1 a -all')), {
    status: 'ERROR',
    count: 1,
    findings: [conflict]
  });
});

test('SPF: rejects a missing record with a null MX record', async (t) => {
  t.deepEqual(await check('SPF', { mx: nullMx }), {
    status: 'ERROR',
    count: null,
    findings: [conflict]
  });
});

test('SPF: accepts -all with real mail servers', async (t) => {
  const zones = {
    mx: { 'a.test': [server('good.test')] },
    txt: { 'a.test': [['v=spf1 -all']] }
  };
  t.deepEqual(await check('SPF', zones), {
    status: 'OK',
    count: 0,
    findings: []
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
    count: 2,
    findings: []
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
    findings: [{ code: 'MX_NO_ADDRESS', values: { servers: ['gone.test'] } }]
  });
});

test('MX: accepts a null record', async (t) => {
  t.deepEqual(await check('MX', { mx: { 'a.test': [server('.', 0)] } }), {
    status: 'OK',
    count: 1,
    findings: [{ code: 'MX_NULL', values: {} }]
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
    findings: [{ code: 'MX_NULL_NEXT_TO_OTHERS', values: {} }]
  });
});

test('MX: rejects a domain without records', async (t) => {
  t.deepEqual(await check('MX', {}), {
    status: 'ERROR',
    count: 0,
    findings: [{ code: 'MX_NO_RECORDS', values: {} }]
  });
});

// Requires mx1.test and mx2.test. Every mail server has an address.
const checkRequiredMx = (...servers) =>
  check(
    'MX',
    {
      mx: servers.length > 0 ? { 'a.test': servers.map((s) => server(s)) } : {},
      a: Object.fromEntries(servers.map((s) => [s, ['192.0.2.1']]))
    },
    { requiredMx: ['mx1.test', 'mx2.test'] }
  );

const missing = (...servers) => ({
  code: 'MX_REQUIRED_MISSING',
  values: { servers }
});
const others = (...servers) => ({
  code: 'MX_OTHER_SERVERS',
  values: { servers }
});

test('MX: accepts exactly the required servers', async (t) => {
  for (const servers of [
    ['mx1.test', 'mx2.test'],
    ['MX2.test.', 'mx1.test']
  ]) {
    t.deepEqual(await checkRequiredMx(...servers), {
      status: 'OK',
      count: 2,
      findings: []
    });
  }
});

test('MX: reports missing and other servers', async (t) => {
  for (const [servers, findings] of [
    [['mx1.test'], [missing('mx2.test')]],
    [['mx1.test', 'mx2.test', 'old.test'], [others('old.test')]],
    [
      ['old.test', 'mx2.test'],
      [missing('mx1.test'), others('old.test')]
    ]
  ]) {
    t.deepEqual(await checkRequiredMx(...servers), {
      status: 'ERROR',
      count: servers.length,
      findings
    });
  }
});

test('MX: required servers next to no records or a null record', async (t) => {
  const both = missing('mx1.test', 'mx2.test');
  t.deepEqual(await checkRequiredMx(), {
    status: 'ERROR',
    count: 0,
    findings: [{ code: 'MX_NO_RECORDS', values: {} }, both]
  });
  t.deepEqual(await checkRequiredMx('.'), {
    status: 'ERROR',
    count: 1,
    findings: [{ code: 'MX_NULL', values: {} }, both]
  });
});

test('MX: reports a required server without an address', async (t) => {
  const zones = { mx: { 'a.test': [server('mx1.test')] } };
  const options = { requiredMx: ['mx1.test'] };
  t.deepEqual(await check('MX', zones, options), {
    status: 'ERROR',
    count: 1,
    findings: [{ code: 'MX_NO_ADDRESS', values: { servers: ['mx1.test'] } }]
  });
});

test('DMARC: accepts reject and shows the policy', async (t) => {
  const zones = { txt: { '_dmarc.a.test': [['v=DMARC1; p=reject']] } };
  t.deepEqual(await check('DMARC', zones), {
    status: 'OK',
    count: 1,
    findings: [
      { code: 'DMARC_POLICY', values: { policy: 'reject', domain: 'a.test' } }
    ]
  });
});

test('DMARC: warns about none', async (t) => {
  const zones = { txt: { '_dmarc.a.test': [['v=DMARC1; p=none']] } };
  t.deepEqual(await check('DMARC', zones), {
    status: 'WARN',
    count: 1,
    findings: [
      {
        code: 'DMARC_POLICY_NONE',
        values: { policy: 'none', domain: 'a.test' }
      }
    ]
  });
});

// Checks a.test with this DMARC record
async function getDmarcProblems(record) {
  const zones = { txt: { '_dmarc.a.test': [[record]] } };
  const { status, findings } = await check('DMARC', zones);
  // The first finding is always the policy itself
  return { status, problems: findings.slice(1) };
}

test('DMARC: warns if subdomains have no protection', async (t) => {
  const problems = [
    { code: 'DMARC_SUBDOMAINS_NONE', values: { domain: 'a.test' } }
  ];
  for (const tags of [
    'p=reject; sp=none',
    'p=quarantine; sp=none',
    'p=reject; sp=none; np=reject'
  ]) {
    t.deepEqual(await getDmarcProblems(`v=DMARC1; ${tags}`), {
      status: 'WARN',
      problems
    });
  }
});

test('DMARC: warns if quarantine only covers some of the mail', async (t) => {
  const partly = (percent) => ({
    code: 'DMARC_PARTLY_APPLIED',
    values: { domain: 'a.test', percent }
  });
  const testMode = {
    code: 'DMARC_TEST_MODE',
    values: { domain: 'a.test' }
  };
  for (const [tags, problems] of [
    ['pct=0', [partly(0)]],
    ['pct=99', [partly(99)]],
    ['t=y', [testMode]],
    ['t=Y; pct=5', [partly(5), testMode]]
  ]) {
    t.deepEqual(await getDmarcProblems(`v=DMARC1; p=quarantine; ${tags}`), {
      status: 'WARN',
      problems
    });
  }
});

test('DMARC: the limits of a parent count too', async (t) => {
  const record = 'v=DMARC1; p=reject; sp=quarantine; pct=10';
  const resolver = fakeResolver({ txt: { '_dmarc.a.test': [[record]] } });
  const results = await checkDomain('www.a.test', resolver);
  t.deepEqual(results[2].findings, [
    {
      code: 'DMARC_POLICY',
      values: { policy: 'quarantine', domain: 'a.test' }
    },
    {
      code: 'DMARC_PARTLY_APPLIED',
      values: { domain: 'a.test', percent: 10 }
    }
  ]);
});

test('DMARC: accepts records that still protect', async (t) => {
  // With reject, the rest is still quarantined. Servers ignore invalid values.
  for (const tags of [
    'p=reject; pct=0',
    'p=reject; t=y',
    'p=reject; sp=quarantine',
    'p=quarantine; pct=100; t=n',
    'p=quarantine; pct=abc',
    'p=quarantine; pct=',
    'p=quarantine; pct=-5',
    'p=quarantine; pct=101'
  ]) {
    t.deepEqual(await getDmarcProblems(`v=DMARC1; ${tags}`), {
      status: 'OK',
      problems: []
    });
  }
});

test('DMARC: rejects a missing record', async (t) => {
  t.deepEqual(await check('DMARC', {}), {
    status: 'ERROR',
    count: 0,
    findings: [{ code: 'DMARC_NO_RECORD', values: {} }]
  });
});

test('reports an invalid name instead of looking it up', async (t) => {
  for (const name of ['me@a.test', 'a..test', `${'x'.repeat(64)}.test`]) {
    // Any lookup would be reported as UNKNOWN
    const results = await checkDomain(name, brokenResolver('ETIMEOUT'));
    t.deepEqual(
      results.map(({ check, status, findings }) => [
        check,
        status,
        findings[0].code
      ]),
      [
        ['SPF', 'ERROR', 'INVALID_NAME'],
        ['MX', 'ERROR', 'INVALID_NAME'],
        ['DMARC', 'ERROR', 'INVALID_NAME']
      ]
    );
  }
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
        findings: [
          {
            code: 'DNS_LOOKUP_FAILED',
            values: { error: code, message: `query ${code}` }
          }
        ]
      }))
    );
  }
});

// Like fakeResolver, but the lookup for the address of slow.test fails
function slowResolver(zones) {
  const resolver = fakeResolver(zones);
  const { resolve4 } = resolver;
  resolver.resolve4 = (name) =>
    name === 'slow.test'
      ? brokenResolver('ETIMEOUT').resolve4()
      : resolve4(name);
  return resolver;
}

const timeout = {
  code: 'DNS_LOOKUP_FAILED',
  values: { error: 'ETIMEOUT', message: 'query ETIMEOUT' }
};

test('SPF: a failed lookup does not hide a missing include', async (t) => {
  const resolver = slowResolver({
    txt: { 'a.test': [['v=spf1 a:slow.test -all']] }
  });
  const [spf] = await checkDomain('a.test', resolver, {
    requiredIncludes: ['need.test']
  });
  t.deepEqual(spf, {
    check: 'SPF',
    domain: 'a.test',
    status: 'ERROR',
    count: 1,
    findings: [
      {
        code: 'SPF_REQUIRED_INCLUDE_MISSING',
        values: { domain: 'a.test', include: 'need.test' }
      },
      timeout
    ]
  });
});

test('MX: a failed lookup does not hide missing and other servers', async (t) => {
  const resolver = slowResolver({ mx: { 'a.test': [server('slow.test')] } });
  const [, mx] = await checkDomain('a.test', resolver, {
    requiredMx: ['mx1.test']
  });
  t.deepEqual(mx, {
    check: 'MX',
    domain: 'a.test',
    status: 'ERROR',
    count: 1,
    findings: [missing('mx1.test'), others('slow.test'), timeout]
  });
});

test('MX: a failed lookup does not hide a server without an address', async (t) => {
  for (const servers of [
    ['slow.test', 'gone.test'],
    ['gone.test', 'slow.test']
  ]) {
    const resolver = slowResolver({
      mx: { 'a.test': servers.map((name) => server(name)) }
    });
    const [, mx] = await checkDomain('a.test', resolver);
    t.is(mx.status, 'ERROR');
    t.deepEqual(mx.findings, [
      { code: 'MX_NO_ADDRESS', values: { servers: ['gone.test'] } },
      timeout
    ]);
  }
});

test('MX: a failed lookup without other problems is UNKNOWN', async (t) => {
  const resolver = slowResolver({
    mx: { 'a.test': [server('slow.test'), server('good.test')] },
    a: { 'good.test': ['192.0.2.1'] }
  });
  const [, mx] = await checkDomain('a.test', resolver);
  t.is(mx.status, 'UNKNOWN');
  t.deepEqual(mx.findings, [timeout]);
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
