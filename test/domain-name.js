const test = require('ava');
const { isDomainName } = require('../lib/domain-name');

test('accepts names up to the maximum length', (t) => {
  const label = 'x'.repeat(63);
  // 253 characters, and a dot at the end doesn't count
  const longest = `${label}.${label}.${label}.${'x'.repeat(61)}`;
  t.true(isDomainName(longest));
  t.true(isDomainName(`${longest}.`));
  t.false(isDomainName(`${longest}x`));
  t.false(isDomainName(`${label}x.test`));
});

test('rejects what only looks like a domain', (t) => {
  for (const value of [
    '',
    '.',
    'localhost',
    'a..test',
    '.a.test',
    'a b.test',
    'https://a.test',
    'me@a.test',
    '192.0.2.1'
  ]) {
    t.false(isDomainName(value), `for ${value}`);
  }
});
