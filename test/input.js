const { mkdtemp, rm, writeFile } = require('node:fs/promises');
const { tmpdir } = require('node:os');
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

test('reports what is neither a file nor a domain', async (t) => {
  for (const input of [
    './nope.txt',
    'nope',
    'https://example.com',
    'me@example.com',
    '192.0.2.1',
    'a..test',
    ''
  ]) {
    const err = await t.throwsAsync(readDomains(input));
    t.true(err.message.includes(`"${input}"`), `for ${input}`);
  }
});

test('reports every wrong line of a file, with its number', async (t) => {
  const folder = await mkdtemp(path.join(tmpdir(), 'domain-sanity-'));
  t.teardown(() => rm(folder, { recursive: true }));
  const file = path.join(folder, 'list.txt');

  // The first line has an invisible mark that some Windows programs add
  const good = '\uFEFFexample.com\r\n\r\n# note\r\n_spf.Example.com.\r\n';
  await writeFile(file, good);
  t.deepEqual(await readDomains(file), ['example.com', '_spf.example.com.']);

  await writeFile(file, `${good}https://a.test\nb.test\nc.test # mine\n`);
  const err = await t.throwsAsync(readDomains(file));
  const lines = err.message.split('\n');
  t.is(lines.length, 2);
  t.regex(lines[0], /list\.txt.*5.*"https:\/\/a\.test"/);
  t.regex(lines[1], /list\.txt.*7.*"c\.test # mine"/);
});
