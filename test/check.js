const test = require('ava');
const { checkDomain } = require('../lib/check');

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

test('SPF: accepts 10 lookups and flags 11', async (t) => {
  const spf = (count) => ({
    txt: { 'a.test': [[`v=spf1 ${'a '.repeat(count)}-all`]] }
  });
  t.deepEqual(await check('SPF', spf(10)), {
    ok: true,
    line: 'OK\tSPF\t10\ta.test'
  });
  t.deepEqual(await check('SPF', spf(11)), {
    ok: false,
    line: 'OVER\tSPF\t11\ta.test'
  });
});

test('SPF: reports a missing record', async (t) => {
  t.deepEqual(await check('SPF', {}), {
    ok: false,
    line: 'ERROR\tSPF\t-\ta.test\ta.test has no SPF record'
  });
});

test('MX: accepts servers with an IPv4 or IPv6 address', async (t) => {
  const zones = {
    mx: { 'a.test': [server('four.test'), server('six.test')] },
    a: { 'four.test': ['192.0.2.1'] },
    aaaa: { 'six.test': ['2001:db8::1'] }
  };
  t.deepEqual(await check('MX', zones), {
    ok: true,
    line: 'OK\tMX\t2\ta.test'
  });
});

test('MX: names the servers without an address', async (t) => {
  const zones = {
    mx: { 'a.test': [server('good.test'), server('gone.test')] },
    a: { 'good.test': ['192.0.2.1'] }
  };
  t.deepEqual(await check('MX', zones), {
    ok: false,
    line: 'ERROR\tMX\t2\ta.test\tno address: gone.test'
  });
});

test('MX: accepts a null record', async (t) => {
  t.deepEqual(await check('MX', { mx: { 'a.test': [server('.', 0)] } }), {
    ok: true,
    line: 'OK\tMX\t1\ta.test\tNULL RECORD'
  });
});

test('MX: rejects a null record next to a real one', async (t) => {
  const zones = {
    mx: { 'a.test': [server('.', 0), server('good.test')] },
    a: { 'good.test': ['192.0.2.1'] }
  };
  t.deepEqual(await check('MX', zones), {
    ok: false,
    line: 'ERROR\tMX\t2\ta.test\tNULL RECORD next to others'
  });
});

test('MX: rejects a domain without records', async (t) => {
  t.deepEqual(await check('MX', {}), {
    ok: false,
    line: 'ERROR\tMX\t0\ta.test\tNO RECORDS'
  });
});
