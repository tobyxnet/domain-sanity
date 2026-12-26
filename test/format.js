const test = require('ava');
const { CODES } = require('../lib/findings');
const { formatJson, formatLine } = require('../lib/format');
const { TEXTS } = require('../lib/texts');

const spf = {
  check: 'SPF',
  domain: 'a.test',
  status: 'OK',
  count: 0,
  findings: []
};

test('puts the columns in order, separated by tabs', (t) => {
  t.is(formatLine(spf), 'OK\tSPF\t0\ta.test');
});

// The texts themselves aren't tested, so we can change them freely
test('there is a text for every finding, and no text too many', (t) => {
  t.deepEqual(Object.keys(TEXTS).sort(), [...CODES].sort());
});

test('adds the texts of all findings at the end', (t) => {
  const line = formatLine({
    ...spf,
    findings: [
      { code: 'MX_NULL', values: {} },
      { code: 'SPF_STOPPED_COUNTING', values: {} }
    ]
  });
  // Four columns, and then both texts in the last one
  const texts = line.split('\t')[4].split('; ');
  t.is(texts.length, 2);
});

test('shows a dash when nothing could be counted', (t) => {
  t.is(
    formatLine({ ...spf, status: 'ERROR', count: null }),
    'ERROR\tSPF\t-\ta.test'
  );
});

test('shows when there is more than was counted', (t) => {
  t.is(
    formatLine({ ...spf, status: 'OVER', count: 50, more: true }),
    'OVER\tSPF\t>50\ta.test'
  );
});

// Records come from strangers. Control codes in them could change the colors or
// the title of the terminal, or fake a line of our output.
const hostile = {
  ...spf,
  domain: 'a\n.test',
  findings: [
    {
      code: 'SPF_INVALID_TERM',
      values: { domain: 'a.test', term: '\u001B]0;x\u0007\t\u009B31m\u202E' }
    }
  ]
};

test('shows control codes as a harmless character', (t) => {
  const line = formatLine(hostile);
  t.is(line.split('\t').length, 5);
  t.notRegex(line.replace(/\t/g, ''), /[\p{Cc}\p{Cf}]/u);
});

test('JSON has no raw control codes, but keeps the values', (t) => {
  const json = formatJson([hostile]);
  t.notRegex(json.replace(/\n/g, ''), /\p{Cc}/u);
  t.deepEqual(JSON.parse(json), [hostile]);
});
