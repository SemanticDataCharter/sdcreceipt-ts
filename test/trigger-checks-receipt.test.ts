/**
 * A trigger is signed only for a Receipt that verifies against the issuer's key document and accepts
 * triggers, as sdcreceipt's `tests/test_trigger_checks_receipt.py` holds it.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { canonicalContent, generateKey, loadKeySet, privateKeyPem, publicKeyPem, receiptDigest, signTrigger, strictParse, triggerMessage, b64urlToRaw, PartyError } from '../src/index.js';
import { checkIssued } from '../src/index.js';
import { configure, handle, TOOLS } from '../src/mcp.js';

const here = dirname(fileURLToPath(import.meta.url));
const KIT = resolve(process.env.SDCRECEIPT_KIT ?? join(here, '..', '..', 'sdcreceipt', 'tests', 'conformance'));
const json = (f: string) => strictParse(readFileSync(join(KIT, f), 'utf8')) as any;
const ISSUER_ID = 'issuer-test-key';
const VENDOR = 'https://vendor.example/.well-known/vsl-key.json';

const issuerDoc = (keys: Record<string, string>) => ({ keys: Object.entries(keys).map(([key_id, public_key_pem]) => ({ key_id, public_key_pem })) });
const kitIssuerDoc = () => issuerDoc(json('keys.json').issuer_keys);
const kitIssuer = () => loadKeySet(kitIssuerDoc());
function openReceipt() {
  const receipt = json('valid-settled.json');
  receipt.settlement.triggers = [];
  return receipt;
}
const party = (receipt: any) => receipt.settlement.parties[0] as string;
const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const b64url = (b: ArrayBuffer) => Buffer.from(b).toString('base64url');

/** `receipt` signed by `key` as ISSUER_ID, its hash recomputed. */
async function signedBy(receipt: any, key: CryptoKey, keyId = ISSUER_ID) {
  const out = structuredClone(receipt);
  out.receipt_hash = toHex(await receiptDigest(out));
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, canonicalContent(out) as Uint8Array<ArrayBuffer>);
  out.signatures = [{ key_id: keyId, alg: 'ES256', sig: b64url(sig) }];
  return out;
}
async function ownIssuer() {
  const pair = await generateKey();
  return { key: pair.privateKey, keys: await loadKeySet(issuerDoc({ [ISSUER_ID]: await publicKeyPem(pair.publicKey) })) };
}
const partyKey = async () => (await generateKey()).privateKey;

// First in this file: the warning is emitted once per process.
test('omitting issuerKeys signs as before and warns that it will be required in 5.0', async () => {
  const warnings: Error[] = [];
  const listen = (w: Error) => warnings.push(w);
  process.on('warning', listen);
  try {
    const receipt = openReceipt();
    const trigger = await signTrigger(await partyKey(), receipt, party(receipt));
    assert.equal(trigger.receipt_id, receipt.receipt_id);
    await new Promise((ok) => setImmediate(ok));
  } finally {
    process.off('warning', listen);
  }
  const w = warnings.find((x) => x.name === 'DeprecationWarning');
  assert.ok(w, 'a DeprecationWarning');
  assert.match(w.message, /5\.0/);
});

test('a genuine Receipt signs', async () => {
  const receipt = openReceipt();
  const trigger = await signTrigger(await partyKey(), receipt, party(receipt), { issuerKeys: await kitIssuer() });
  assert.equal(trigger.receipt_id, receipt.receipt_id);
});

test('an unsigned Receipt is refused', async () => {
  const receipt = openReceipt();
  receipt.signatures = [];
  await assert.rejects(signTrigger(await partyKey(), receipt, party(receipt), { issuerKeys: await kitIssuer() }), (e: Error) => e instanceof PartyError && /does not verify/.test(e.message));
});

test("a Receipt signed by another key under the issuer's key_id is refused", async () => {
  const receipt = openReceipt();
  const other = await signedBy(receipt, await partyKey(), receipt.signatures[0].key_id);
  await assert.rejects(signTrigger(await partyKey(), other, party(other), { issuerKeys: await kitIssuer() }), /does not verify/);
});

test('altered terms with the real receipt_id and condition_hash are refused', async () => {
  const altered = openReceipt();
  altered.payload_hash = '0'.repeat(64);
  await assert.rejects(signTrigger(await partyKey(), altered, party(altered), { issuerKeys: await kitIssuer() }), /receipt_hash/);
});

test('a DENY Receipt is refused, while the same Receipt with PERMIT passes', async () => {
  const { key, keys } = await ownIssuer();
  const receipt = openReceipt();
  await checkIssued(await signedBy(receipt, key), keys);
  const denied = structuredClone(receipt);
  denied.governance.decision = 'DENY';
  const signed = await signedBy(denied, key);
  await assert.rejects(signTrigger(await partyKey(), signed, party(signed), { issuerKeys: keys }), /DENY/);
});

test('no issuer keys, or none of the issuer checks run, is refused', async () => {
  const receipt = openReceipt();
  await assert.rejects(checkIssued(receipt, new Map()), /No issuer keys/);
  await assert.rejects(checkIssued([], await kitIssuer()), /JSON object/);
  await assert.rejects(signTrigger(await partyKey(), { receipt_id: 'r' }, VENDOR, { issuerKeys: await kitIssuer() }), /no settlement block/);
});

test('the signed message uses the verified values', async () => {
  const pair = await generateKey();
  const receipt = openReceipt();
  const trigger = await signTrigger(pair.privateKey, receipt, party(receipt), { issuerKeys: await kitIssuer() });
  const message = triggerMessage(receipt.receipt_id, receipt.settlement.condition_hash);
  const ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pair.publicKey, b64urlToRaw(trigger.signature) as Uint8Array<ArrayBuffer>, message as Uint8Array<ArrayBuffer>);
  assert.ok(ok);
});

// The MCP server.

const signingConfig = async () => ({ signingKeyPem: await privateKeyPem(await partyKey()), signingKeyId: VENDOR });
const list = async () => (((await handle({ id: 1, method: 'tools/list' })) as any).result.tools as { name: string }[]).map((t) => t.name);
const sign = async (receipt: unknown) => ((await handle({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'sign_trigger', arguments: { receipt } } })) as any);

test('MCP: without issuer keys, signing is neither listed nor performed', async () => {
  configure(await signingConfig());
  assert.ok(!(await list()).includes('sign_trigger'));
  const r = (await sign(openReceipt())).result;
  assert.ok(r.isError && /--issuer-keys/.test(r.content[0].text));
  configure({});
});

test('MCP: with issuer keys, a genuine Receipt signs and an altered one is refused', async () => {
  configure({ ...(await signingConfig()), issuerKeys: await kitIssuer() });
  assert.ok((await list()).includes('sign_trigger'));
  const receipt = openReceipt();
  const ok = (await sign(receipt)).result;
  assert.ok(!ok.isError, ok.content[0].text);
  assert.equal(JSON.parse(ok.content[0].text).trigger.receipt_id, receipt.receipt_id);
  const enveloped = (await sign({ receipt, governance: { decision: 'PERMIT' } })).result;
  assert.ok(!enveloped.isError, 'the issuer envelope is read');
  receipt.payload_hash = '0'.repeat(64);
  const altered = (await sign(receipt)).result;
  assert.ok(altered.isError && /does not verify/.test(altered.content[0].text));
  configure({});
});

test("MCP: a DENY in the issuer's envelope is refused, in either place", async () => {
  configure({ ...(await signingConfig()), issuerKeys: await kitIssuer() });
  for (const envelope of [{ receipt: openReceipt(), governance: { decision: 'DENY' } }, { receipt: openReceipt(), status: 'issued', decision: 'DENY' }]) {
    const r = (await sign(envelope)).result;
    assert.ok(r.isError && /DENY/.test(r.content[0].text));
  }
  configure({});
});

test('MCP: issuer keys are not taken per call', () => {
  const schema = TOOLS.find((t) => t.name === 'sign_trigger')!.inputSchema as { properties: Record<string, unknown> };
  assert.ok(!('issuer_keys' in schema.properties) && !('issuerKeys' in schema.properties));
});

const cli = (args: string[], input = '') =>
  spawnSync(process.execPath, ['--import', 'tsx', join(here, '..', 'src', 'cli.ts'), ...args], { encoding: 'utf8', input });

test('MCP: the start-up option loads the document; --key without it says so', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'issuer-'));
  writeFileSync(join(dir, 'issuer.json'), JSON.stringify(kitIssuerDoc()));
  writeFileSync(join(dir, 'party.pem'), await privateKeyPem(await partyKey()));
  const request = '{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n';
  const names = (run: ReturnType<typeof cli>) => JSON.parse(run.stdout.trim()).result.tools.map((t: { name: string }) => t.name);

  const withKeys = cli(['mcp', '--key', join(dir, 'party.pem'), '--key-id', VENDOR, '--issuer-keys', join(dir, 'issuer.json')], request);
  assert.ok(names(withKeys).includes('sign_trigger'), withKeys.stderr);
  assert.doesNotMatch(withKeys.stderr, /--issuer-keys/);

  const without = cli(['mcp', '--key', join(dir, 'party.pem'), '--key-id', VENDOR], request);
  assert.ok(!names(without).includes('sign_trigger'));
  assert.match(without.stderr, /--key without --issuer-keys/);

  // Two documents claiming one key_id are refused, as party documents are.
  const twice = cli(['mcp', '--issuer-keys', join(dir, 'issuer.json'), '--issuer-keys', join(dir, 'issuer.json')], request);
  assert.equal(twice.status, 2);
});
