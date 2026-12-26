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

async function check(name, zones) {
  const results = await checkDomain('a.test', fakeResolver(zones));
  return results.find((result) => result.line.split('\t')[1] === name);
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

test('SPF: accepts 10 lookups and flags 11', async (t) => {
  const spf = (count) => ({
    txt: { 'a.test': [[`v=spf1 ${'a '.repeat(count)}-all`]] }
  });
  t.deepEqual(await check('SPF', spf(10)), {
    status: 'OK',
    line: 'OK\tSPF\t10\ta.test'
  });
  t.deepEqual(await check('SPF', spf(11)), {
    status: 'OVER',
    line: `OVER\tSPF\t11\ta.test\t${'a 1, '.repeat(10)}a 1`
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
    line: 'OVER\tSPF\t13\ta.test\tinclude:big.test 9, include:small.test 3, mx 1'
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
  const line = 'OVER\tSPF\t>50\ta.test\tstopped counting';

  const resolver = endlessResolver();
  const [spf] = await checkDomain('a.test', resolver);
  t.deepEqual(spf, { status: 'OVER', line });
  // 51 for SPF, and a few for DMARC
  t.true(resolver.queries < 60);

  const [withNullMx] = await checkDomain(
    'a.test',
    endlessResolver({ 'a.test': [server('.', 0)] })
  );
  t.deepEqual(withNullMx, { status: 'OVER', line });
});

test('SPF: reports a missing record', async (t) => {
  t.deepEqual(await check('SPF', {}), {
    status: 'ERROR',
    line: 'ERROR\tSPF\t-\ta.test\ta.test has no SPF record'
  });
});

test('SPF: rejects +all', async (t) => {
  const zones = { txt: { 'a.test': [['v=spf1 +all']] } };
  t.deepEqual(await check('SPF', zones), {
    status: 'ERROR',
    line: 'ERROR\tSPF\t-\ta.test\t+all lets anyone send as a.test'
  });
});

test('SPF: rejects all without a sign', async (t) => {
  const zones = { txt: { 'a.test': [['v=spf1 all']] } };
  t.deepEqual(await check('SPF', zones), {
    status: 'ERROR',
    line: 'ERROR\tSPF\t-\ta.test\t+all lets anyone send as a.test'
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
    line: 'ERROR\tSPF\t-\ta.test\t+all lets anyone send as open.test'
  });
});

test('SPF: rejects an unknown mechanism', async (t) => {
  const zones = { txt: { 'a.test': [['v=spf1 includ:b.test -all']] } };
  t.deepEqual(await check('SPF', zones), {
    status: 'ERROR',
    line: 'ERROR\tSPF\t-\ta.test\ta.test contains an invalid SPF term: includ:b.test'
  });
});

test('SPF: ignores an unknown modifier', async (t) => {
  const zones = { txt: { 'a.test': [['v=spf1 foo=bar -all']] } };
  t.deepEqual(await check('SPF', zones), {
    status: 'OK',
    line: 'OK\tSPF\t0\ta.test'
  });
});

const neutral =
  'a.test has no opinion on other senders, change to ~all or -all in due time';

test('SPF: accepts ?all or no all with a recommendation', async (t) => {
  for (const record of ['v=spf1 mx ?all', 'v=spf1 mx']) {
    const zones = { txt: { 'a.test': [[record]] } };
    t.deepEqual(await check('SPF', zones), {
      status: 'OK',
      line: `OK\tSPF\t1\ta.test\t${neutral}`
    });
  }
});

test('SPF: a redirect leaves the opinion to the other record', async (t) => {
  const zones = (record) => ({
    txt: { 'a.test': [['v=spf1 redirect=b.test']], 'b.test': [[record]] }
  });
  t.deepEqual(await check('SPF', zones('v=spf1 ~all')), {
    status: 'OK',
    line: 'OK\tSPF\t1\ta.test'
  });
  t.deepEqual(await check('SPF', zones('v=spf1 ?all')), {
    status: 'OK',
    line: `OK\tSPF\t1\ta.test\t${neutral.replace('a.test', 'b.test')}`
  });
});

test('SPF: an included ?all needs no recommendation', async (t) => {
  const zones = {
    txt: {
      'a.test': [['v=spf1 include:b.test -all']],
      'b.test': [['v=spf1 ?all']]
    }
  };
  t.deepEqual(await check('SPF', zones), {
    status: 'OK',
    line: 'OK\tSPF\t1\ta.test'
  });
});

const conflict = 'NULL RECORD but SPF is not exactly v=spf1 -all';
const nullMx = { 'a.test': [server('.', 0)] };

test('SPF: accepts exactly -all with a null MX record', async (t) => {
  const zones = { mx: nullMx, txt: { 'a.test': [['v=spf1 -all']] } };
  t.deepEqual(await check('SPF', zones), {
    status: 'OK',
    line: 'OK\tSPF\t0\ta.test'
  });
});

test('SPF: rejects anything else with a null MX record', async (t) => {
  const line = async (record) => {
    const zones = { mx: nullMx, txt: { 'a.test': [[record]] } };
    const result = await check('SPF', zones);
    t.is(result.status, 'ERROR');
    return result.line;
  };

  t.is(await line('v=spf1 ~all'), `ERROR\tSPF\t0\ta.test\t${conflict}`);
  t.is(await line('v=spf1 a -all'), `ERROR\tSPF\t1\ta.test\t${conflict}`);
});

test('SPF: rejects a missing record with a null MX record', async (t) => {
  t.deepEqual(await check('SPF', { mx: nullMx }), {
    status: 'ERROR',
    line: `ERROR\tSPF\t-\ta.test\t${conflict}`
  });
});

test('SPF: accepts -all with real mail servers', async (t) => {
  const zones = {
    mx: { 'a.test': [server('good.test')] },
    txt: { 'a.test': [['v=spf1 -all']] }
  };
  t.deepEqual(await check('SPF', zones), {
    status: 'OK',
    line: 'OK\tSPF\t0\ta.test'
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
    line: 'OK\tMX\t2\ta.test'
  });
});

test('MX: names the servers without an address', async (t) => {
  const zones = {
    mx: { 'a.test': [server('good.test'), server('gone.test')] },
    a: { 'good.test': ['192.0.2.1'] }
  };
  t.deepEqual(await check('MX', zones), {
    status: 'ERROR',
    line: 'ERROR\tMX\t2\ta.test\tno address: gone.test'
  });
});

test('MX: accepts a null record', async (t) => {
  t.deepEqual(await check('MX', { mx: { 'a.test': [server('.', 0)] } }), {
    status: 'OK',
    line: 'OK\tMX\t1\ta.test\tNULL RECORD'
  });
});

test('MX: rejects a null record next to a real one', async (t) => {
  const zones = {
    mx: { 'a.test': [server('.', 0), server('good.test')] },
    a: { 'good.test': ['192.0.2.1'] }
  };
  t.deepEqual(await check('MX', zones), {
    status: 'ERROR',
    line: 'ERROR\tMX\t2\ta.test\tNULL RECORD next to others'
  });
});

test('MX: rejects a domain without records', async (t) => {
  t.deepEqual(await check('MX', {}), {
    status: 'ERROR',
    line: 'ERROR\tMX\t0\ta.test\tNO RECORDS'
  });
});

test('DMARC: accepts reject and shows the policy', async (t) => {
  const zones = { txt: { '_dmarc.a.test': [['v=DMARC1; p=reject']] } };
  t.deepEqual(await check('DMARC', zones), {
    status: 'OK',
    line: 'OK\tDMARC\t1\ta.test\tpolicy is reject'
  });
});

test('DMARC: accepts none with a recommendation', async (t) => {
  const zones = { txt: { '_dmarc.a.test': [['v=DMARC1; p=none']] } };
  t.deepEqual(await check('DMARC', zones), {
    status: 'OK',
    line: 'OK\tDMARC\t1\ta.test\tpolicy is none, change to quarantine or reject in due time'
  });
});

test('DMARC: rejects a missing record', async (t) => {
  t.deepEqual(await check('DMARC', {}), {
    status: 'ERROR',
    line: 'ERROR\tDMARC\t0\ta.test\tNO RECORDS'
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
      results.map((result) => result.line),
      ['SPF', 'MX', 'DMARC'].map(
        (name) => `UNKNOWN\t${name}\t-\ta.test\tquery ${code}`
      )
    );
  }
});

test('an invalid name is an ERROR', async (t) => {
  const results = await checkDomain('a..test', brokenResolver('EBADNAME'));
  t.true(results.every((result) => result.status === 'ERROR'));
});

test('the exit code puts real problems first', (t) => {
  t.is(getExitCode(new Set(['OK'])), 0);
  t.is(getExitCode(new Set(['OK', 'ERROR'])), 1);
  t.is(getExitCode(new Set(['OK', 'OVER'])), 1);
  t.is(getExitCode(new Set(['OK', 'UNKNOWN'])), 3);
  t.is(getExitCode(new Set(['UNKNOWN', 'ERROR'])), 1);
});
