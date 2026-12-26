const test = require('ava');
const { getSpfCosts } = require('../lib/spf');

// Checks a record with just this term. Every other domain has a harmless record.
async function check(term) {
  const resolver = {
    resolveTxt: async (domain) =>
      domain === 'a.test' ? [[`v=spf1 ${term}`]] : [['v=spf1 -all']]
  };
  return getSpfCosts('a.test', resolver);
}

const valid = {
  ip4: ['ip4:192.0.2.1', 'ip4:192.0.2.0/24', '-ip4:192.0.2.0/32'],
  ip6: [
    'ip6:2001:db8::1',
    'ip6:2001:DB8::/32',
    'ip6:2001:db8::/128',
    'ip6:::1',
    'ip6:::ffff:192.0.2.1'
  ],
  'a and mx': [
    'a',
    'a/24',
    'a//64',
    'a/24//64',
    'a:b.test',
    'mx',
    'mx:_spf.b.test/24//64',
    'a:%{d}/24',
    'a:me@b.test'
  ],
  'include, exists and ptr': [
    'include:b.test',
    'include:b.test.',
    'include:_spf.b.test',
    'include:b.xn--p1ai',
    'exists:%{i}.b.test',
    'ptr',
    'ptr:b.test'
  ],
  all: ['-all', '~all', '?all'],
  modifiers: [
    'redirect=b.test',
    'redirect=%{d}.b.test',
    'foo=bar',
    'exp=b.test',
    'exp='
  ]
};

const invalid = {
  ip4: [
    'ip4',
    'ip4:',
    'ip4/24',
    'ip4:1.2.3',
    'ip4:1.2.3.256',
    'ip4:01.2.3.4',
    'ip4:192.0.2.0/33',
    'ip4:192.0.2.0/024',
    'ip4:192.0.2.0/',
    'ip4:192.0.2.0/24/24',
    'ip4:2001:db8::1'
  ],
  ip6: [
    'ip6',
    'ip6:',
    'ip6/64',
    'ip6:2001:db8::g',
    'ip6:2001:db8:::1',
    'ip6:2001:db8::/129',
    'ip6:2001:db8::/',
    'ip6:fe80::1%eth0',
    'ip6:192.0.2.1'
  ],
  'a and mx': [
    'a:',
    'a/',
    'a:/24',
    'a/33',
    'a//129',
    'a:192.0.2.1',
    'a:b.test/x',
    'mx/99',
    'mx:b'
  ],
  'include, exists and ptr': [
    'include',
    'include:',
    'include:b',
    'include:b..test',
    'include:192.0.2.1',
    'include:b.test/24',
    'exists',
    'exists:',
    'ptr:',
    'ptr/24'
  ],
  all: ['all:b.test', 'all/24'],
  redirect: ['redirect=', 'redirect=b', 'redirect=192.0.2.1'],
  'modifiers with a sign': [
    '+redirect=b.test',
    '-redirect=b.test',
    '~foo=bar',
    '?exp=b.test',
    '+a=b.test'
  ],
  'other characters than plain ones': [
    'a:münchen.test',
    'include:münchen.test',
    'exists:%{i}.münchen.test'
  ]
};

for (const [name, terms] of Object.entries(valid)) {
  test(`accepts valid values: ${name}`, async (t) => {
    for (const term of terms) {
      await t.notThrowsAsync(check(term), `for ${term}`);
    }
  });
}

for (const [name, terms] of Object.entries(invalid)) {
  test(`rejects invalid values: ${name}`, async (t) => {
    for (const term of terms) {
      const err = await t.throwsAsync(check(term), undefined, `for ${term}`);
      t.deepEqual(err.finding, {
        code: 'SPF_INVALID_TERM',
        values: { domain: 'a.test', term }
      });
    }
  });
}
