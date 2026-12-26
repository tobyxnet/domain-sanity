const test = require('ava');
const { formatLine } = require('../lib/format');

const spf = { check: 'SPF', domain: 'a.test', status: 'OK', count: 0 };

test('puts the columns in order, separated by tabs', (t) => {
  t.is(formatLine(spf), 'OK\tSPF\t0\ta.test');
});

test('adds the details at the end', (t) => {
  t.is(
    formatLine({ ...spf, details: 'something to say' }),
    'OK\tSPF\t0\ta.test\tsomething to say'
  );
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
