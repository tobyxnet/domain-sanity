const test = require('ava');
const { CODES } = require('../lib/findings');
const { formatLine } = require('../lib/format');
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
