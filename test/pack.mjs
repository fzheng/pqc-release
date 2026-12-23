import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

// Exercise npm's actual archive, exports and executable outside the source checkout.
const cwd = mkdtempSync(join(tmpdir(), 'pqc-consumer-'));
try {
  // npm 12 returns a map keyed by package name. Earlier versions return an array.
  const [pack] = Object.values(JSON.parse(execFileSync('npm', [
    'pack', '--json', '--ignore-scripts', '--pack-destination', cwd,
  ])));
  const expected = ['README.md', 'LICENSE', 'SECURITY.md', 'dist/cli.js',
    'docs/api.md', 'docs/format.md', 'docs/github-actions.md'];
  for (const module of ['files', 'format', 'index', 'keys', 'verify']) {
    expected.push('dist/' + module + '.js', 'dist/' + module + '.d.ts');
  }
  // Require literal paths even on a clean runner where broad globs may appear safe.
  assert.deepEqual(JSON.parse(readFileSync('package.json')).files.sort(), expected.sort());
  assert.deepEqual(pack.files.map(file => file.path).sort(), [...expected, 'package.json'].sort());
  assert.ok(pack.files.find(file => file.path === 'dist/cli.js').mode & 0o100);
  const archive = readFileSync(join(cwd, pack.filename));

  writeFileSync(join(cwd, 'package.json'), JSON.stringify({ private: true, type: 'module' }));
  execFileSync('npm', ['install', '--ignore-scripts', '--no-fund', '--no-audit', '--prefer-offline',
    './' + pack.filename], { cwd, stdio: 'inherit' });
  const installed = JSON.parse(readFileSync(join(cwd, 'node_modules/pqc-release/package.json')));
  const dependency = JSON.parse(readFileSync(join(cwd, 'node_modules/fips-crypto/package.json')));
  const locked = JSON.parse(readFileSync('package-lock.json')).packages['node_modules/fips-crypto'];
  assert.deepEqual(installed.dependencies, { 'fips-crypto': locked.version });
  assert.equal(dependency.version, locked.version);
  const consumerLock = JSON.parse(readFileSync(join(cwd, 'package-lock.json'))).packages;
  assert.equal(consumerLock['node_modules/fips-crypto'].integrity, locked.integrity);

  writeFileSync(join(cwd, 'consumer.mts'), `
    import assert from 'node:assert/strict';
    import { randomBytes } from 'node:crypto';
    import { writeFileSync } from 'node:fs';
    import { generateKeyPair, signFile, verifyFile } from 'pqc-release';
    import { verifyBytes } from 'pqc-release/verify';
    const name = 'download.bin';
    const bytes = new Uint8Array([1, 2, 3]);
    writeFileSync(name, bytes);
    const passphrase = randomBytes(32).toString('hex');
    const { privateKey, publicKey } = await generateKeyPair(passphrase);
    const signature: string = await signFile(name, { privateKey, passphrase });
    const valid: boolean = await verifyFile(name, { publicKey, signature });
    assert.equal(valid, true);
    assert.equal(await verifyBytes(bytes, { name, publicKey, signature }), true);
    writeFileSync('public.key', publicKey);
    writeFileSync(name + '.sig', signature);
  `);
  execFileSync(process.execPath, [resolve('node_modules/typescript/bin/tsc'), '--module', 'NodeNext',
    '--target', 'ES2022', '--strict', '--types', 'node', '--typeRoots', resolve('node_modules/@types'),
    'consumer.mts'], { cwd, stdio: 'inherit' });
  execFileSync(process.execPath, ['consumer.mjs'], { cwd, stdio: 'inherit' });

  const cli = join(cwd, 'node_modules/.bin/pqc-release');
  assert.equal(execFileSync(cli, ['--version'], { cwd, encoding: 'utf8' }).trim(), pack.version);
  execFileSync(cli, ['verify', 'download.bin', '--key', 'public.key'], { cwd, stdio: 'inherit' });
  // Release automation uploads the very same bytes exercised by this installation.
  if (process.env.PQC_RELEASE_DIR) {
    assert.equal(pack.filename, 'pqc-release-' + installed.version + '.tgz');
    writeFileSync(join(process.env.PQC_RELEASE_DIR, pack.filename), archive, { flag: 'wx' });
  }
  console.log('Packed module passed TypeScript, JavaScript and installed CLI checks.');
} finally {
  rmSync(cwd, { recursive: true, force: true });
}
