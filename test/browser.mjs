import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { build } from 'esbuild';
import { chromium } from 'playwright';
import { generateKeyPair, signBytes } from 'pqc-release';

const { outputFiles } = await build({
  stdin: { contents: "export { verifyBytes } from 'pqc-release/verify'", resolveDir: process.cwd() },
  bundle: true, format: 'esm', platform: 'browser', target: 'es2022', minify: true, write: false,
});

// esbuild preserves the WASM URL relative to the generated ES module.
const wasm = 'fips_crypto_wasm_bg.wasm';
const assets = new Map([
  ['/', ['text/html', '<!doctype html><title>Browser verifier</title>']],
  ['/verify.js', ['text/javascript', outputFiles[0].text]],
  ['/' + wasm, ['application/wasm', readFileSync('node_modules/fips-crypto/dist/pkg/' + wasm)]],
]);

const name = 'download.bin';
const bytes = [0, 1, 128, 255];
const passphrase = randomBytes(32).toString('hex');
const { privateKey, publicKey } = await generateKeyPair(passphrase);
const signature = await signBytes(Uint8Array.from(bytes), { name, privateKey, passphrase });

const browser = await chromium.launch();
try {
  const page = await browser.newPage({ serviceWorkers: 'block' });
  const origin = 'https://pqc-release.test';
  const requests = [];
  await page.route('**/*', route => {
    const url = new URL(route.request().url());
    requests.push(url.href);
    const asset = assets.get(url.pathname);
    if (url.origin !== origin || !asset) return route.abort();
    return route.fulfill({ contentType: asset[0], body: asset[1] });
  });
  await page.goto(origin);
  const results = await page.evaluate(async ({ bytes, options }) => {
    const { verifyBytes } = await import('/verify.js');
    const data = Uint8Array.from(bytes);
    const valid = await verifyBytes(data, options);
    data[0] ^= 1;
    return [valid, await verifyBytes(data, options)];
  }, { bytes, options: { name, publicKey, signature } });
  assert.deepEqual(results, [true, false]);
  assert.deepEqual(requests, [...assets.keys()].map(path => origin + path));
  console.log('Chromium verified a Node signature and rejected a modified file.');
} finally {
  await browser.close();
}
