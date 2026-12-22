import assert from 'node:assert/strict';
import { createHash, createPublicKey, randomBytes, verify as verifyNative } from 'node:crypto';
import { writeFile, mkdtemp, rm, symlink, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { before, after, test } from 'node:test';
import { initMlDsa, ml_dsa65 } from 'fips-crypto/ml-dsa';
import { generateKeyPair, keyFingerprint, signFile, verifyFile, signBytes, verifyBytes,
  encodePublicKey, decodePublicKey, VerificationError } from 'pqc-release';
import { verifyBytes as portableVerify } from 'pqc-release/verify';

const dir = await mkdtemp(join(tmpdir(), 'pqc-api-'));
const passphrase = randomBytes(32).toString('hex');
const name = 'client-1.0.0.tgz';
const file = join(dir, name);
const data = randomBytes(1024 * 1024 + 17);
let local, verification, service, serviceKeys;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const flip = field => (field[0] === 'A' ? 'B' : 'A') + field.slice(1);

before(async () => {
  await writeFile(file, data);
  const { publicKey, privateKey } = await generateKeyPair(passphrase);
  local = { privateKey, passphrase };
  verification = { name, publicKey, signature: await signFile(file, local) };
  await initMlDsa();
  serviceKeys = await ml_dsa65.keygen();
  service = {
    publicKey: encodePublicKey(serviceKeys.publicKey),
    sign: (message, context) => ml_dsa65.sign(serviceKeys.secretKey, message, context),
  };
});

after(async () => {
  serviceKeys?.secretKey.fill(0);
  await rm(dir, { recursive: true, force: true });
});

test('streamed signatures verify with the Node and portable byte APIs', async () => {
  assert.equal(await verifyFile(file, verification), true);
  assert.equal(await portableVerify(data, verification), true);
  assert.equal(await verifyBytes(data, { ...verification, name: 'client-2.tgz' }), false);
  assert.equal(await verifyBytes(data.subarray(1), verification), false);
  assert.equal(await verifyBytes(data, { ...verification, publicKey: service.publicKey }), false);
  const modified = Buffer.from(data);
  modified[262144] ^= 1;
  assert.equal(await verifyBytes(modified, verification), false);
});

test('raw ML-DSA-65 independently verifies the documented release record and context', async () => {
  const record = Buffer.from(JSON.stringify({ v: 1, algorithm: 'ML-DSA-65', name, size: data.length, sha256: sha(data) }));
  const context = Buffer.from('pqc-release/v1');
  const sig = Buffer.from(verification.signature.trim().split('.')[1], 'base64url');
  const key = decodePublicKey(verification.publicKey);
  assert.equal(await ml_dsa65.verify(key, record, sig, context), true);
  assert.equal(await ml_dsa65.verify(key, record, sig), false);
  assert.equal(await ml_dsa65.verify(key, data, sig, context), false);
  if (Number(process.versions.node.split('.')[0]) >= 26) {
    const native = createPublicKey({ key, format: 'raw-public', asymmetricKeyType: 'ml-dsa-65' });
    assert.equal(verifyNative(null, record, { key: native, context }, sig), true);
  }
});

test('public key conversion, fingerprints and strict text encoding', async () => {
  const { publicKey, signature } = verification;
  const bytes = decodePublicKey(publicKey);
  assert.equal(bytes.length, 1952);
  assert.equal(encodePublicKey(bytes), publicKey);
  assert.equal(keyFingerprint(publicKey), 'sha256:' + sha(bytes));
  assert.equal(await verifyBytes(data, { name, publicKey: publicKey.trim(), signature: signature.trim() + '\r\n' }), true);
  assert.throws(() => encodePublicKey(bytes.slice(1)));
  for (const malformed of [signature, publicKey.trim() + '=', publicKey + '\n', publicKey.replace('v1', 'v2')]) {
    assert.throws(() => decodePublicKey(malformed));
  }
  for (const invalid of ['', signature + ' ', signature.slice(1), signature + signature, 'A'.repeat(17000)]) {
    await assert.rejects(verifyBytes(data, { name, publicKey, signature: invalid }), VerificationError);
  }
  const [prefix, value] = signature.split('.');
  assert.equal(await verifyBytes(data, { name, publicKey, signature: prefix + '.' + flip(value) }), false);
});

test('key files enforce passphrase policy, authenticate the header, payload and tag', async () => {
  for (const pass of ['', 'short', 'a'.repeat(65537), 'test passphrase\ud800']) {
    await assert.rejects(generateKeyPair(pass));
  }
  await assert.rejects(signBytes(data, { ...local, name, passphrase: 'another long passphrase' }));
  for (let i = 0; i <= 5; i++) {
    const fields = local.privateKey.trim().split('.');
    fields[i] = flip(fields[i]);
    await assert.rejects(signBytes(data, { ...local, name, privateKey: fields.join('.') }));
  }
});

test('the expected public key is enforced for a local signer', async () => {
  const signer = { ...local, publicKey: verification.publicKey };
  const pending = signFile(file, signer);
  signer.publicKey = service.publicKey;
  const signature = await pending;
  assert.equal(await verifyFile(file, { ...verification, signature }), true);
  await assert.rejects(signBytes(data, { ...signer, name }), /pinned public key/);
  await assert.rejects(signFile(file, { ...local, publicKey: '' }), /envelope/);
});

test('verification checks the framing before attempting expensive file reads', async () => {
  const missing = join(dir, 'absent.tgz');
  await assert.rejects(verifyFile(missing, { ...verification, signature: 'bad' }), VerificationError);
  await assert.rejects(verifyFile(missing, { ...verification, publicKey: 'bad' }), /envelope/);
  await assert.rejects(verifyBytes(data, { ...verification, name: '../../bad' }), TypeError);
});

test('external signer returns a signature for empty files and Unicode basenames', async () => {
  const name = 'update 1.0 🔏.zip';
  const bytes = new Uint8Array();
  const signature = await signBytes(bytes, { name, ...service });
  const path = join(dir, name);
  await writeFile(path, bytes);
  assert.equal(await verifyFile(path, { signature, publicKey: service.publicKey }), true);
  assert.equal(await verifyBytes(bytes, { signature, publicKey: service.publicKey, name }), true);
});

test('a reused options object cannot change the signing identity during a file read', async () => {
  const options = { ...service };
  const pending = signFile(file, options);
  options.publicKey = verification.publicKey;
  options.sign = () => { throw new Error('unexpected signing service'); };
  assert.equal(await verifyFile(file, { signature: await pending, publicKey: service.publicKey }), true);
});

test('invalid or mismatched external signer responses cannot produce release signatures', async () => {
  const bad = { name, ...service };
  await assert.rejects(signBytes(data, { ...bad, sign: async () => new Uint8Array() }));
  await assert.rejects(signBytes(data, { ...bad, publicKey: verification.publicKey }));
  await assert.rejects(signBytes(data, { ...bad, ...local }));
  await assert.rejects(signBytes(data, { ...bad, sign: async (record, context) => {
    record[0] ^= 1;
    return service.sign(record, context);
  } }));
});

test('only valid file basenames can be signed', async () => {
  for (const name of ['', '.', '..', 'dir/file', 'dir\\file', 'file\n', 'bad\0name', 'a:b', 'é'.repeat(128), '\ud800']) {
    await assert.rejects(signBytes(data, { ...service, name }), TypeError);
  }
  await assert.rejects(signFile(dir, service));
  if (process.platform !== 'win32') {
    const link = join(dir, 'alias');
    await symlink(file, link);
    await assert.rejects(signFile(link, service));
  }
});

const manifest = join(dir, 'SHA256SUMS');
const line = sha(data) + '  ' + name;
async function signedManifest(contents) {
  await writeFile(manifest, contents);
  return { publicKey: service.publicKey, signature: await signFile(manifest, service), artifacts: [file] };
}

test('manifest verification checks only requested files and never opens listed paths', async () => {
  const other = join(dir, 'unavailable');
  const record = await signedManifest(sha('other') + ' *unavailable\r\n' + line + '\r\n');
  assert.equal(await verifyFile(manifest, record), true);
  assert.equal(await verifyFile(manifest, { ...record, artifacts: [file, file] }), false);
  assert.equal(await verifyFile(manifest, { ...record, artifacts: [join(dir, 'not-listed')] }), false);
  await assert.rejects(verifyFile(manifest, { ...record, artifacts: [] }), TypeError);
  await assert.rejects(verifyFile(manifest, { ...record, artifacts: [other] }), { code: 'ENOENT' });
  await writeFile(manifest, '../untrusted');
  assert.equal(await verifyFile(manifest, record), false);
});

test('a cwd change cannot redirect a requested artifact during verification', async () => {
  const original = process.cwd();
  const second = join(dir, 'second');
  await mkdir(second);
  await writeFile(join(second, name), 'different bytes');
  const record = await signedManifest(line);
  try {
    process.chdir(dir);
    const check = verifyFile('SHA256SUMS', { ...record, artifacts: [name] });
    process.chdir(second);
    assert.equal(await check, true);
  } finally {
    process.chdir(original);
  }
});

test('even signed malformed or ambiguous manifests are rejected', async () => {
  for (const entry of [line, sha(data) + '  ../app', sha(data) + '  /app', sha(data) + '  a/b',
    sha(data) + '  a\\b', sha(data) + '  .', 'bad hash', '', ' ' + line]) {
    const record = await signedManifest(line + '\n' + entry + '\n');
    await assert.rejects(verifyFile(manifest, record), VerificationError);
  }
  const broken = await signedManifest(Buffer.from([0xff, 0xff]));
  await assert.rejects(verifyFile(manifest, broken), VerificationError);
  await writeFile(manifest, Buffer.alloc(8 * 1024 * 1024 + 1));
  await assert.rejects(verifyFile(manifest, broken), VerificationError);
});
