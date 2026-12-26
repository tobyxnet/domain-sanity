const { execFile, spawn } = require('node:child_process');
const { once } = require('node:events');
const { devNull } = require('node:os');
const path = require('node:path');
const process = require('node:process');
const test = require('ava');

const cli = path.join(__dirname, '..', 'cli.js');

// Runs the real command and returns its exit code and error output
function run(...args) {
  return new Promise((resolve) => {
    execFile(process.execPath, [cli, ...args], (err, stdout, stderr) => {
      resolve({ code: err ? err.code : 0, stdout, stderr });
    });
  });
}

test('shows how to use it when there is no domain', async (t) => {
  const { code, stderr } = await run();
  t.is(code, 2);
  t.regex(stderr, /^Usage:/);
});

// The first input is an empty file, so nothing is looked up and the test works
// offline. The error proves that the second input was read too.
test('reads every input, not only the first', async (t) => {
  const { code, stderr } = await run(devNull, './nope.txt');
  t.is(code, 2);
  t.regex(stderr, /nope\.txt/);
});

test('reports all wrong inputs at once, before checking any', async (t) => {
  const { code, stdout, stderr } = await run(
    'example.com',
    'https://a.test',
    __dirname,
    'evil\u001B[31m'
  );
  t.is(code, 2);
  t.is(stdout, '');
  t.is(stderr.trim().split('\n').length, 3);
  t.false(stderr.includes('\u001B'));
});

// I decided to also output JSON, because not doing it before was not really smart.
// This checks that a JSON output is present. With no domains, it still has to be
// valid JSON!
test('prints a JSON list with --json', async (t) => {
  const { code, stdout } = await run('--json', devNull);
  t.is(code, 0);
  t.is(stdout, '[]\n');
});

// Like "domain-sanity ... | head -3", where head stops reading early
test('stops quietly when nobody reads the output anymore', async (t) => {
  const child = spawn(process.execPath, [cli, '--json', devNull]);
  child.stdout.destroy();
  let stderr = '';
  child.stderr.on('data', (chunk) => {
    stderr += chunk;
  });

  const [code] = await once(child, 'close');
  t.is(stderr, '');
  t.is(code, 141);
});

test('explains the usage after a wrong option', async (t) => {
  for (const args of [
    ['--jsn', devNull],
    [devNull, '--require-include'],
    ['--require-include', 'include:b.test', devNull],
    ['--require-mx', '192.0.2.1', devNull]
  ]) {
    const { code, stderr } = await run(...args);
    t.is(code, 2);
    t.regex(stderr, /Usage:/);
  }
});

test('accepts several requirements', async (t) => {
  const { code, stderr } = await run(
    '--require-include',
    'b.test',
    '--require-include=c.test',
    '--require-mx',
    'mx.test',
    devNull
  );
  t.is(stderr, '');
  t.is(code, 0);
});
