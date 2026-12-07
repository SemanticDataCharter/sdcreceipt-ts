/**
 * Inputs refused or bounded, as sdcreceipt's `tests/test_strict_inputs.py` holds them: key
 * documents, the ECDSA curve, and settle's retries.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { afterEach, beforeEach, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { generateKey, KeyError, loadKeySet, publicKeyFromPem, publicKeyPem, settle, SettleError, strictParse, verify, type PublicKey } from '../src/index.js';
import { IN_PROGRESS_ATTEMPTS, retryAfterMs, timing } from '../src/settle.js';

const here = dirname(fileURLToPath(import.meta.url));
const KIT = resolve(process.env.SDCRECEIPT_KIT ?? join(here, '..', '..', 'sdcreceipt', 'tests', 'conformance'));
const json = (f: string) => strictParse(readFileSync(join(KIT, f), 'utf8')) as any;

const pem = async () => publicKeyPem((await generateKey()).publicKey);

test('a verificationMethod listed twice is refused', async () => {
  const did = { verificationMethod: [{ id: 'did:web:a.example#k', publicKeyPem: await pem() }, { id: 'did:web:a.example#k', publicKeyPem: await pem() }] };
  await assert.rejects(loadKeySet(did), (e: Error) => e instanceof KeyError && /more than once/.test(e.message));
});

test('a verificationMethod cannot reuse a key_id from `keys`', async () => {
  const doc = {
    keys: [{ key_id: 'https://a.example/k', public_key_pem: await pem(), status: 'active', not_before: '2026-01-01T00:00:00Z', not_after: null }],
    verificationMethod: [{ id: 'https://a.example/k', publicKeyPem: await pem() }],
  };
  await assert.rejects(loadKeySet(doc), (e: Error) => e instanceof KeyError && /more than once/.test(e.message));
});

test('distinct ids across both lists still load', async () => {
  const doc = { keys: [{ key_id: 'https://a.example/k', public_key_pem: await pem() }], verificationMethod: [{ id: 'did:web:a.example#k', publicKeyPem: await pem() }] };
  assert.deepEqual(new Set((await loadKeySet(doc)).keys()), new Set(['https://a.example/k', 'did:web:a.example#k']));
});

test('an ES256 key on another curve is refused by verify', async () => {
  const keys = json('keys.json');
  const issuerKeys = new Map<string, PublicKey>();
  for (const [k, v] of Object.entries(keys.issuer_keys)) issuerKeys.set(k, await publicKeyFromPem(v, k));
  const es256 = [...issuerKeys].find(([, k]) => k.alg === 'ES256')![0];
  // A key map built by hand can hold any CryptoKey under ES256; loadKeySet only imports P-256.
  const p384 = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign', 'verify'])).publicKey;
  issuerKeys.set(es256, { alg: 'ES256', cryptoKey: p384 });
  const result = await verify(json('valid-settled.json'), { issuerKeys });
  const check = result.checks.find((c) => c.name === `signature[${es256}]`);
  assert.ok(check && !check.passed, JSON.stringify(result.checks));
  assert.match(check.detail, /the stated key is not an ECDSA P-256 key/);
});

test('a Retry-After that is empty, unreadable, negative or not finite uses the default', () => {
  for (const value of ['', '  ', 'nan', 'NaN', 'inf', 'Infinity', '-inf', '-5', 'x', '0x10', '0b1', null]) {
    assert.equal(retryAfterMs(value, 2000), 2000, String(value));
  }
  assert.equal(retryAfterMs('0', 2000), 0);
  assert.equal(retryAfterMs(' 1.5 ', 2000), 1500);
  assert.equal(retryAfterMs('3600', 2000), 30_000);
  assert.equal(retryAfterMs('1e3', 2000), 30_000, 'read as a number, as float() reads it, then capped');
});

const realFetch = globalThis.fetch;
const realSleep = timing.sleep;
let slept: number[] = [];
let calls = 0;
const OPTIONS = { token: 't', endpoint: 'https://issuer.example/settle', targetState: 'final', currentState: 'draft', condition: { on: 'x' }, parties: ['https://a.example/k', 'https://b.example/k'] };

/** Every call answers `status` with this Retry-After, until `cap` calls, after which it answers 200 (so a loop without a bound ends). */
function busy(status: number, retryAfter: string, code = '', cap = 200) {
  globalThis.fetch = (async () => {
    calls++;
    if (calls > cap) return new Response(JSON.stringify({ receipt_id: 'r' }), { status: 200 });
    return new Response(JSON.stringify({ error: 'busy', code }), { status, headers: { 'retry-after': retryAfter } });
  }) as typeof fetch;
}

beforeEach(() => {
  slept = [];
  calls = 0;
  timing.sleep = async (ms) => void slept.push(ms);
});
afterEach(() => {
  globalThis.fetch = realFetch;
  timing.sleep = realSleep;
});

test('a 409 in progress with Retry-After 0 stops after a bounded count, naming the key', async () => {
  busy(409, '0', 'idempotency_in_progress');
  await assert.rejects(settle('<p/>', { ...OPTIONS, idempotencyKey: 'k-zero' }), (e: SettleError) => {
    assert.equal(e.code, 'idempotency_in_progress');
    assert.match(e.message, /k-zero/);
    return true;
  });
  assert.equal(calls, IN_PROGRESS_ATTEMPTS + 1);
  assert.equal(IN_PROGRESS_ATTEMPTS, 20);
});

for (const value of ['nan', '-1', '']) {
  test(`a 5xx with Retry-After ${JSON.stringify(value)} uses the backoff`, async () => {
    busy(503, value);
    await assert.rejects(settle('<p/>', { ...OPTIONS, idempotencyKey: 'k-nan' }), (e: SettleError) => e instanceof SettleError && /k-nan/.test(e.message));
    assert.deepEqual(slept, [1000, 2000, 4000]);
  });
}

test('an unexpected failure after the request is a SettleError naming the key', async () => {
  busy(503, '1');
  timing.sleep = async () => {
    throw new RangeError('something unforeseen');
  };
  await assert.rejects(settle('<p/>', { ...OPTIONS, idempotencyKey: 'k-other' }), (e: Error) => {
    assert.ok(e instanceof SettleError, String(e));
    assert.match(e.message, /k-other/);
    assert.match(e.message, /RangeError: something unforeseen/);
    return true;
  });
});
