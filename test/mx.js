const test = require('ava');
const { getMxRecords } = require('../lib/mx');

// Fails the way real DNS lookups do, with an error code
function failingResolver(code) {
  return {
    async resolveMx() {
      const err = new Error(`queryMx ${code}`);
      err.code = code;
      throw err;
    }
  };
}

test('sorts MX records by priority', async (t) => {
  const resolver = {
    async resolveMx() {
      return [
        { exchange: 'backup.test', priority: 20 },
        { exchange: 'main.test', priority: 5 }
      ];
    }
  };
  t.deepEqual(await getMxRecords('a.test', resolver), [
    { exchange: 'main.test', priority: 5 },
    { exchange: 'backup.test', priority: 20 }
  ]);
});

test('returns an empty list when there are no MX records', async (t) => {
  t.deepEqual(await getMxRecords('a.test', failingResolver('ENODATA')), []);
  t.deepEqual(await getMxRecords('a.test', failingResolver('ENOTFOUND')), []);
});

test('passes on other DNS errors', async (t) => {
  await t.throwsAsync(getMxRecords('a.test', failingResolver('ETIMEOUT')), {
    code: 'ETIMEOUT'
  });
});
