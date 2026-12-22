import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { constants, existsSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
const version = JSON.parse(readFileSync(new URL('../package.json', import.meta.url))).version;
const cwd = mkdtempSync(join(tmpdir(), 'pqc-cli-'));
const pass = 'release testing only 🔐 ';
const path = file => join(cwd, file);
const write = (file, value) => writeFileSync(path(file), value);
const read = file => readFileSync(path(file), 'utf8');

function run(args, status = 0, passphrase) {
  const env = { ...process.env };
  delete env.PQC_RELEASE_PASSPHRASE;
  if (passphrase !== undefined) env.PQC_RELEASE_PASSPHRASE = passphrase;
  const result = spawnSync(process.execPath, [cli, ...args], { cwd, env, encoding: 'utf8', timeout: 30000 });
  assert.ifError(result.error);
  assert.equal(result.status, status, `${args[0]} failed with status ${result.status}. ${result.stderr}`);
  if (status) assert.doesNotMatch(result.stdout, /verified/i);
  if (passphrase) assert.ok(!(result.stdout + result.stderr).includes(passphrase));
  return result;
}

after(() => rmSync(cwd, { recursive: true, force: true }));

before(() => {
  write('password', pass + '\r\n');
  run(['keygen', '--passphrase-file', 'password']);
});

test('CLI help and version match the installed package', () => {
  assert.match(run(['--help']).stdout, /--artifact/);
  assert.equal(run(['--version']).stdout.trim(), version);
});

test('keygen protects the private key and fingerprint prints only the key ID', () => {
  if (process.platform !== 'win32') assert.equal(statSync(path('private.key')).mode & 0o077, 0);
  assert.ok(!read('private.key').includes(pass));
  const id = run(['fingerprint', '--key', 'public.key']).stdout.trim();
  assert.match(id, /^[^\s]+$/);
  assert.ok(id.length >= 32 && id.length < 128);
});

test('sign and verify work offline and reject changed files and malformed signatures', () => {
  write('app.zip', new Uint8Array([0, 1, 255]));
  run(['sign', 'app.zip', '--key', 'private.key'], 0, pass);
  const verify = ['verify', 'app.zip', '--key', 'public.key'];
  assert.match(run(verify).stdout, /Signature verified/);
  const sig = read('app.zip.sig');
  run(['sign', 'app.zip', '--key', 'private.key'], 2, pass);
  assert.equal(read('app.zip.sig'), sig);
  write('app.zip', new Uint8Array([0, 1, 254]));
  run(verify, 1);
  write('app.zip.sig', '{}');
  run(verify, 1);
});

test('verify checks every explicitly requested file in a signed manifest', () => {
  const files = ['example.tgz', 'evidence.zip'];
  const lines = files.map(name => {
    write(name, name);
    return createHash('sha256').update(name).digest('hex') + '  ' + name + '\n';
  });
  write('SHA256SUMS', lines.join(''));
  run(['sign', 'SHA256SUMS', '--key', 'private.key', '--out', 'detached.sig', '--passphrase-file', 'password']);
  const verify = ['verify', 'SHA256SUMS', '--key', 'public.key', '--signature', 'detached.sig',
    '--artifact', files[0], '--artifact', files[1]];
  assert.match(run(verify).stdout, /Verified 2/);
  write(files[1], 'changed');
  run(verify, 1);
});

test('keygen rejects conflicting outputs, ambiguous secrets and weak passwords', () => {
  const original = read('public.key');
  run(['keygen', '--private-key', 'unused.key'], 2, pass);
  assert.equal(read('public.key'), original);
  assert.equal(existsSync(path('unused.key')), false);
  run(['keygen', '--private-key', 'same', '--public-key', './same'], 2, pass);
  assert.equal(existsSync(path('same')), false);
  const keygen = ['keygen', '--private-key', 'test.key', '--public-key', 'test.pub'];
  run(keygen, 2);
  run([...keygen, '--passphrase-file', 'password'], 2, pass);
  run(keygen, 2, 'too short');
  assert.equal(existsSync(path('test.key')), false);
});

test('signing with a wrong passphrase leaves no output or leaked password', () => {
  write('sample', 'bytes');
  run(['sign', 'sample', '--key', 'private.key'], 2, 'wrong password 11111');
  assert.equal(existsSync(path('sample.sig')), false);
});

test('the CLI accepts a matching public key and refuses a different signing identity', () => {
  write('pinned', 'sample');
  run(['keygen', '--private-key', 'second.key', '--public-key', 'second.pub'], 0, pass);
  const sign = ['sign', 'pinned', '--key', 'private.key', '--public-key'];
  run([...sign, 'second.pub'], 2, pass);
  assert.equal(existsSync(path('pinned.sig')), false);
  run([...sign, 'public.key'], 0, pass);
  run(['verify', 'pinned', '--key', 'public.key']);
});

test('CLI rejects symlinked key, passphrase and signature inputs and existing outputs',
  { skip: !constants.O_NOFOLLOW }, () => {
    write('real-file', 'bytes');
    run(['sign', 'real-file', '--key', 'private.key'], 0, pass);
    for (const source of ['private.key', 'password', 'public.key', 'real-file.sig']) {
      symlinkSync(source, path(source + '.link'));
    }
    run(['fingerprint', '--key', 'public.key.link'], 2);
    run(['verify', 'real-file', '--key', 'public.key', '--signature', 'real-file.sig.link'], 2);
    run(['sign', 'real-file', '--out', 'out.sig', '--key', 'private.key.link'], 2, pass);
    run(['sign', 'real-file', '--out', 'out.sig', '--key', 'private.key', '--passphrase-file', 'password.link'], 2);
    assert.equal(existsSync(path('out.sig')), false);
    const original = read('public.key');
    run(['sign', 'real-file', '--key', 'private.key', '--out', 'public.key.link'], 2, pass);
    assert.equal(read('public.key'), original);
  });

test('rejects malformed arguments, unexpected options and oversized input', () => {
  const rejected = run(['keygen', '--passphrase=' + pass], 2);
  assert.ok(!rejected.stderr.includes(pass));
  run(['verify', 'sample', '--key', 'public.key', '--key', 'public.key'], 2);
  run(['sign', 'sample', '--key', 'private.key', '--artifact', 'sample'], 2, pass);
  run(['verify', 'sample', 'extra', '--key', 'public.key'], 2);
  write('huge', 'x'.repeat(65537));
  run(['fingerprint', '--key', 'huge'], 2);
});
