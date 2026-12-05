/**
 * Settle accepts an Idempotency-Key header; a repeated request with the same key returns the first
 * response. The client's side: one key per call, the same key and the same bytes on every retry,
 * 409 waited out, a caller's key passed through, an unusable key named before any request.
 */
import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import { after, afterEach, before, beforeEach, test } from 'node:test';
import { checkIdempotencyKey, settle, SettleError } from '../src/index.js';
import { timing } from '../src/settle.js';
import { configure, handle } from '../src/mcp.js';

const PAYLOAD = '<sdc4:dm-x xmlns:sdc4="https://semanticdatacharter.com/ns/sdc4/"><sdc4:current-state>ordered</sdc4:current-state></sdc4:dm-x>';
const OPTIONS = { token: 't', targetState: 'shipped', condition: { on: 'goods received' }, parties: ['https://a.example/k', 'https://b.example/k'] };
const OK = { receipt: { version: '1.1', receipt_id: 'r-1' }, wallet: { charged: 1000, balance: 5 } };
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

type Step = { status: number; body: unknown; headers?: Record<string, string> } | 'hang';
let steps: Step[] = [];
let seen: { key?: string; body: string }[] = [];
let slept: number[] = [];
let server: Server;
let url = '';
const realSleep = timing.sleep;

before(async () => {
  server = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      seen.push({ key: req.headers['idempotency-key'] as string | undefined, body });
      const step = steps.shift() ?? { status: 200, body: OK };
      const answer = (s: Exclude<Step, 'hang'>) => res.writeHead(s.status, { 'content-type': 'application/json', ...s.headers }).end(JSON.stringify(s.body));
      if (step === 'hang') setTimeout(() => answer({ status: 200, body: OK }), 400);
      else answer(step);
    });
  });
  await new Promise<void>((ok) => server.listen(0, '127.0.0.1', () => ok()));
  url = `http://127.0.0.1:${(server.address() as { port: number }).port}/settle`;
});
after(() => server.close());
beforeEach(() => {
  steps = [];
  seen = [];
  slept = [];
  timing.sleep = async (ms) => void slept.push(ms);
});
afterEach(() => {
  timing.sleep = realSleep;
});

const inProgress = (): Step => ({ status: 409, body: { error: 'still running', code: 'idempotency_in_progress' }, headers: { 'retry-after': '5' } });

test('a key is sent with every call, a new one each call', async () => {
  await settle(PAYLOAD, { ...OPTIONS, endpoint: url });
  await settle(PAYLOAD, { ...OPTIONS, endpoint: url });
  assert.match(seen[0].key!, UUID);
  assert.notEqual(seen[0].key, seen[1].key);
});

test("a caller's key passes through unchanged, trimmed as the issuer trims it", async () => {
  await settle(PAYLOAD, { ...OPTIONS, endpoint: url, idempotencyKey: 'order-42/settle' });
  assert.equal(seen[0].key, 'order-42/settle');
  assert.equal(checkIdempotencyKey('  k-1 '), 'k-1');
});

test('an unusable key is refused before any request', async () => {
  for (const bad of ['   ', 'x'.repeat(256), 'café', 'tab\there']) {
    await assert.rejects(settle(PAYLOAD, { ...OPTIONS, endpoint: url, idempotencyKey: bad }), (e: SettleError) => e.code === 'idempotency_key_invalid');
  }
  assert.equal(seen.length, 0);
});

test('a 5xx is retried with the same key and the same bytes', async () => {
  steps = [{ status: 502, body: { error: 'bad gateway' } }, { status: 503, body: { error: 'busy' } }];
  assert.deepEqual(await settle(PAYLOAD, { ...OPTIONS, endpoint: url }), OK);
  assert.equal(seen.length, 3);
  assert.equal(new Set(seen.map((s) => s.key)).size, 1);
  assert.equal(new Set(seen.map((s) => s.body)).size, 1);
  assert.deepEqual(slept, [1000, 2000]);
});

test('a timeout is retried with the same key and the same bytes', async () => {
  steps = ['hang'];
  // The first attempt times out at 100 ms; each retry gets the same 100 ms, and the stand-in answers
  // the retry at once.
  assert.deepEqual(await settle(PAYLOAD, { ...OPTIONS, endpoint: url, timeoutMs: 100 }), OK);
  assert.equal(seen.length, 2);
  assert.equal(seen[0].key, seen[1].key);
  assert.equal(seen[0].body, seen[1].body);
});

test('an unreachable issuer names the key to run again with', async () => {
  const gone = createServer();
  await new Promise<void>((ok) => gone.listen(0, '127.0.0.1', () => ok()));
  const goneUrl = `http://127.0.0.1:${(gone.address() as { port: number }).port}/settle`;
  await new Promise<void>((ok) => gone.close(() => ok()));
  await assert.rejects(settle(PAYLOAD, { ...OPTIONS, endpoint: goneUrl, idempotencyKey: 'k-unreachable' }), /k-unreachable/);
  assert.deepEqual(slept, [1000, 2000, 4000]);
});

test('409 in progress waits Retry-After and asks again with the same key', async () => {
  steps = [inProgress(), inProgress()];
  assert.deepEqual(await settle(PAYLOAD, { ...OPTIONS, endpoint: url }), OK);
  assert.deepEqual(slept, [5000, 5000]);
  assert.equal(new Set(seen.map((s) => s.key)).size, 1);
});

test('409 that never clears stops, with the code and the key', async () => {
  steps = Array.from({ length: 20 }, inProgress);
  await assert.rejects(
    settle(PAYLOAD, { ...OPTIONS, endpoint: url, idempotencyKey: 'k-busy', timeoutMs: 10_000 }),
    (e: SettleError) => e.code === 'idempotency_in_progress' && e.message.includes('k-busy'),
  );
  assert.ok(slept.reduce((a, b) => a + b, 0) <= 30_000);
});

test('a reused key is not retried and carries the code; the issuer 400 surfaces', async () => {
  steps = [{ status: 422, body: { error: 'reused', code: 'idempotency_key_reused' } }];
  await assert.rejects(settle(PAYLOAD, { ...OPTIONS, endpoint: url }), (e: SettleError) => e.code === 'idempotency_key_reused');
  assert.equal(seen.length, 1);
  assert.deepEqual(slept, []);
  steps = [{ status: 400, body: { error: 'bad key', code: 'idempotency_key_invalid' } }];
  await assert.rejects(settle(PAYLOAD, { ...OPTIONS, endpoint: url }), (e: SettleError) => e.code === 'idempotency_key_invalid' && /bad key/.test(e.message));
});

test('a replay is success', async () => {
  steps = [{ status: 200, body: OK, headers: { 'idempotent-replayed': 'true' } }];
  assert.deepEqual(await settle(PAYLOAD, { ...OPTIONS, endpoint: url, idempotencyKey: 'k-1' }), OK);
});

test('MCP settle returns the key it used, and passes a given key back unchanged', async () => {
  configure({ issuerEndpoint: url, issuerToken: 't' });
  const call = async (extra: Record<string, unknown>) => {
    const reply = (await handle({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'settle', arguments: { payload: PAYLOAD, target_state: 'shipped', condition: { on: 'x' }, parties: OPTIONS.parties, ...extra } },
    })) as { result: { content: { text: string }[]; isError?: boolean } };
    assert.ok(!reply.result.isError, reply.result.content[0].text);
    return JSON.parse(reply.result.content[0].text) as { idempotency_key: string };
  };
  const first = await call({});
  assert.match(first.idempotency_key, UUID);
  const again = await call({ idempotency_key: first.idempotency_key });
  assert.equal(again.idempotency_key, first.idempotency_key);
  assert.equal(seen[0].key, seen[1].key);
  assert.equal(seen[0].body, seen[1].body);
});

test('a 5xx after the retries names the key', async () => {
  steps = Array.from({ length: 4 }, () => ({ status: 503, body: { error: 'busy' } }));
  await assert.rejects(settle(PAYLOAD, { ...OPTIONS, endpoint: url, idempotencyKey: 'k-5xx' }), /k-5xx/);
  assert.equal(seen.length, 4);
});
