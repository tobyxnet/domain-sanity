const path = require('node:path');
const test = require('ava');
const { readDomains } = require('../lib/input');

const example = path.join(__dirname, '..', 'domains.example.txt');

test('reads domains from a file, without comments and blank lines', async (t) => {
  t.deepEqual(await readDomains(example), [
    'example.com',
    'gmail.com',
    'github.com',
    'does-not-exist-x7q2.com'
  ]);
});

test('takes a single domain when there is no such file', async (t) => {
  t.deepEqual(await readDomains('Example.com'), ['example.com']);
});

test('reports a missing file when it cannot be a domain', async (t) => {
  await t.throwsAsync(readDomains('./nope.txt'), { code: 'ENOENT' });
  await t.throwsAsync(readDomains('nope'), { code: 'ENOENT' });
});
