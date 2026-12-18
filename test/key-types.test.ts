/**
 * SDCStudio 4.34 keys: a run key settles on the run-time API (the REST API refuses it), a build key
 * stays on the REST endpoint, and a build key's charge above its approval threshold waits for a
 * person's approval. The keys here are made up; none reaches a real issuer.
 */
import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import { after, afterEach, before, beforeEach, test } from 'node:test';
import { ApprovalRequired, settle, SettleError, SettleRejected, splitResponse } from '../src/index.js';
import { timing } from '../src/settle.js';
import { configure, handle } from '../src/mcp.js';

const RUN_KEY = 'sdcstudio_run_FAKEFAKEFAKE';
const BUILD_KEY = 'sdcstudio_build_FAKEFAKEFAKE';
const PAYLOAD = '<sdc4:dm-x xmlns:sdc4="https://semanticdatacharter.com/ns/sdc4/"><sdc4:current-state>ordered</sdc4:current-state></sdc4:dm-x>';
const OPTIONS = { targetState: 'shipped', condition: { on: 'goods received' }, parties: ['https://a.example/k', 'https://b.example/k'] };
const VSL_OK = { receipt: { version: '1.1', receipt_id: 'r-1' }, governance: { decision: 'ALLOW', settleable: true }, wallet: { charged: 1000, balance: 5 } };
const RUNTIME_OK = {
  receipt_id: 'r-2',
  decision: 'ALLOW',
  settleable: true,
  receipt: { version: '1.1', receipt_id: 'r-2' },
  verification: { verified: true },
  charged: true,
  charged_credits: 3,
  balance_credits: 97,
  next: 'Each party triggers with its own key.',
  governance: { current_state: 'shipped', allowed_transitions: [{ target_state: 'delivered' }] },
  user_text: { governance: { hint: 'Deliver next.' } },
};

type Step = { status: number; body: unknown; headers?: Record<string, string> };
type Seen = { url: string; authorization?: string; key?: string; approval?: string; body: string };
let steps: Step[] = [];
let seen: Seen[] = [];
let slept: number[] = [];
let server: Server;
let origin = '';
let vsl = '';
const realSleep = timing.sleep;

before(async () => {
  server = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      seen.push({
        url: req.url ?? '',
        authorization: req.headers.authorization,
        key: req.headers['idempotency-key'] as string | undefined,
        approval: req.headers['sdc-approval'] as string | undefined,
        body,
      });
      const step = steps.shift() ?? { status: 200, body: VSL_OK };
      res.writeHead(step.status, { 'content-type': 'application/json', ...step.headers }).end(JSON.stringify(step.body));
    });
  });
  await new Promise<void>((ok) => server.listen(0, '127.0.0.1', () => ok()));
  origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  vsl = `${origin}/api/v1/vsl/settle`;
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

test('a run key on the REST endpoint goes to the run-time settle with Bearer, answered in the REST envelope', async () => {
  steps = [{ status: 201, body: RUNTIME_OK }];
  const answer = await settle(PAYLOAD, { ...OPTIONS, token: RUN_KEY, endpoint: vsl });
  assert.equal(seen[0].url, '/api/v1/runtime/settle');
  assert.equal(seen[0].authorization, `Bearer ${RUN_KEY}`);
  const sent = JSON.parse(seen[0].body);
  assert.deepEqual(Object.keys(sent).sort(), ['condition', 'current_state', 'parties', 'payload', 'target_state']);
  const { receipt, meta } = splitResponse(answer);
  assert.deepEqual(receipt, RUNTIME_OK.receipt);
  assert.deepEqual(meta.governance, {
    hint: 'Deliver next.',
    current_state: 'shipped',
    allowed_transitions: [{ target_state: 'delivered' }],
    decision: 'ALLOW',
    settleable: true,
  });
  assert.deepEqual(meta.wallet, { charged_credits: 3, balance_credits: 97 });
  assert.deepEqual(meta.verification, { verified: true });
  assert.deepEqual(meta.next, RUNTIME_OK.next);
});

test('a run key on any other path is left as the caller gave it', async () => {
  steps = [{ status: 200, body: VSL_OK }];
  await settle(PAYLOAD, { ...OPTIONS, token: RUN_KEY, endpoint: `${origin}/custom/settle` });
  assert.equal(seen[0].url, '/custom/settle');
  assert.equal(seen[0].authorization, `Token ${RUN_KEY}`);
});

test('a build key, and an older sdcs_ key, stay on the REST endpoint with Token', async () => {
  for (const token of [BUILD_KEY, 'sdcs_FAKEFAKEFAKE']) {
    steps = [{ status: 200, body: VSL_OK }];
    assert.deepEqual(await settle(PAYLOAD, { ...OPTIONS, token, endpoint: vsl }), VSL_OK);
    assert.equal(seen.at(-1)!.url, '/api/v1/vsl/settle');
    assert.equal(seen.at(-1)!.authorization, `Token ${token}`);
  }
});

const approvalRequired = (url: string): Step => ({
  status: 403,
  body: {
    error: 'This charge needs approval.',
    error_type: 'approval_required',
    approval_url: url,
    approval_id: 'apv_123',
    approval_header: 'SDC-Approval',
    estimated_cost_credits: 40,
    approval_threshold_credits: 25,
  },
});

test('approval_required becomes ApprovalRequired; the retry sends SDC-Approval with the same bytes and key', async () => {
  steps = [approvalRequired(`${origin}/approvals/apv_123`), { status: 201, body: VSL_OK }];
  const options = { ...OPTIONS, token: BUILD_KEY, endpoint: vsl, idempotencyKey: 'order-42' };
  const err = (await settle(PAYLOAD, options).catch((e) => e)) as ApprovalRequired;
  assert.ok(err instanceof ApprovalRequired);
  assert.ok(err instanceof SettleError);
  assert.equal(err.code, 'approval_required');
  assert.equal(err.approvalId, 'apv_123');
  assert.equal(err.approvalUrl, `${origin}/approvals/apv_123`);
  assert.equal(err.approvalUrlOnIssuer, true);
  assert.equal(err.estimatedCostCredits, 40);
  assert.equal(err.pending, false);
  assert.match(err.message, /40 credits/);
  assert.match(err.message, /Nothing was spent/);
  assert.match(err.message, new RegExp(`at ${origin}/approvals/apv_123`));
  assert.match(err.message, /same idempotency key \(order-42\) and approval id apv_123/);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].approval, undefined);

  assert.deepEqual(await settle(PAYLOAD, { ...options, approvalId: err.approvalId }), VSL_OK);
  assert.equal(seen[1].approval, 'apv_123');
  assert.equal(seen[1].key, seen[0].key);
  assert.equal(seen[1].body, seen[0].body);
});

test('an approval page on another host is quoted, not offered', async () => {
  steps = [approvalRequired('https://elsewhere.example/approve')];
  const err = (await settle(PAYLOAD, { ...OPTIONS, token: BUILD_KEY, endpoint: vsl }).catch((e) => e)) as ApprovalRequired;
  assert.ok(err instanceof ApprovalRequired);
  assert.equal(err.approvalUrlOnIssuer, false);
  assert.match(err.message, /"https:\/\/elsewhere\.example\/approve" as the approval page, which is not on /);
});

test('approval_pending is an ApprovalRequired that is pending', async () => {
  steps = [{ status: 403, body: { error: 'Not approved yet.', error_type: 'approval_pending' } }];
  const err = (await settle(PAYLOAD, { ...OPTIONS, token: BUILD_KEY, endpoint: vsl, approvalId: 'apv_123' }).catch((e) => e)) as ApprovalRequired;
  assert.ok(err instanceof ApprovalRequired);
  assert.equal(err.pending, true);
  assert.equal(err.approvalId, 'apv_123');
  assert.match(err.message, /not been approved yet\. Nothing was spent/);
});

test('an ended approval is a SettleError that says which, and that nothing was spent', async () => {
  for (const [code, words] of [
    ['approval_denied', 'was denied'],
    ['approval_used', 'has already been used'],
    ['approval_mismatch', 'does not match this request'],
    ['approval_expired', 'has expired'],
  ]) {
    steps = [{ status: 403, body: { error: 'x', error_type: code } }];
    const err = (await settle(PAYLOAD, { ...OPTIONS, token: BUILD_KEY, endpoint: vsl, approvalId: 'apv_9' }).catch((e) => e)) as SettleError;
    assert.ok(!(err instanceof ApprovalRequired));
    assert.equal(err.code, code);
    assert.match(err.message, new RegExp(`approval apv_9 ${words}`));
    assert.match(err.message, /Nothing was spent/);
  }
});

test('an unusable approval id is refused before any request', async () => {
  for (const bad of ['', 'has space', 'x'.repeat(129), 'a/b']) {
    await assert.rejects(settle(PAYLOAD, { ...OPTIONS, token: BUILD_KEY, endpoint: vsl, approvalId: bad }), (e: SettleError) => e.code === 'approval_id_invalid');
  }
  assert.equal(seen.length, 0);
});

test('a run-time 422 with allowed_transitions in said, or in user_text.said, is a SettleRejected', async () => {
  const said = { current_state: 'ordered', allowed_transitions: [{ target_state: 'cancelled' }], workflow: [{ path: 'main', states: ['ordered', 'cancelled'] }], hint: 'Cancel instead.' };
  for (const body of [
    { error: 'Refused.', error_type: 'governance_refused', said },
    { error: 'Refused.', error_type: 'state_mismatch', user_text: { said } },
  ]) {
    steps = [{ status: 422, body }];
    const err = (await settle(PAYLOAD, { ...OPTIONS, token: RUN_KEY, endpoint: vsl }).catch((e) => e)) as SettleRejected;
    assert.ok(err instanceof SettleRejected);
    assert.equal(err.message, 'Refused.');
    assert.equal(err.code, body.error_type);
    assert.equal(err.currentState, 'ordered');
    assert.deepEqual(err.allowed, said.allowed_transitions);
    assert.equal(err.hint, 'Cancel instead.');
    assert.match(err.explain(), /you can go to: cancelled/);
  }
});

test('a run-time 409 idempotency_in_progress in error_type is waited out', async () => {
  steps = [{ status: 409, body: { error: 'still running', error_type: 'idempotency_in_progress' }, headers: { 'retry-after': '2' } }, { status: 200, body: RUNTIME_OK }];
  const answer = await settle(PAYLOAD, { ...OPTIONS, token: RUN_KEY, endpoint: vsl });
  assert.deepEqual(slept, [2000]);
  assert.equal(seen.length, 2);
  assert.equal(seen[0].key, seen[1].key);
  assert.equal(splitResponse(answer).receipt.receipt_id, 'r-2');
});

test('another 403 carries the issuer text, and a run-key refusal says which key to use', async () => {
  steps = [{ status: 403, body: { error: 'This key may not spend that much.', error_type: 'key_spend_limit' } }];
  let err = (await settle(PAYLOAD, { ...OPTIONS, token: RUN_KEY, endpoint: vsl }).catch((e) => e)) as SettleError;
  assert.equal(err.code, 'key_spend_limit');
  assert.match(err.message, /This key may not spend that much\./);
  assert.doesNotMatch(err.message, /build key/);

  // A run key that reached the REST API anyway (a proxy path, say) is told where it belongs.
  steps = [{ status: 403, body: { detail: 'This is a run key (sdcstudio_run_...). Use a build key for the REST API.' } }];
  err = (await settle(PAYLOAD, { ...OPTIONS, token: BUILD_KEY, endpoint: `${origin}/proxy/settle` }).catch((e) => e)) as SettleError;
  assert.match(err.message, /This is a run key/);
  assert.match(err.message, /A run key settles on the run-time API .* the REST endpoint needs a build key\./);

  // A run key on a custom path that is not the run-time API is told the same, whatever the detail says.
  steps = [{ status: 403, body: { detail: 'Forbidden.' } }];
  err = (await settle(PAYLOAD, { ...OPTIONS, token: RUN_KEY, endpoint: `${origin}/proxy/settle` }).catch((e) => e)) as SettleError;
  assert.match(err.message, /Forbidden\. A run key settles on the run-time API/);
});

test('an approval id the issuer gives in a shape settle would refuse is not offered', async () => {
  steps = [{ status: 403, body: { error_type: 'approval_required', approval_id: 'has space', estimated_cost_credits: 40 } }];
  const err = (await settle(PAYLOAD, { ...OPTIONS, token: BUILD_KEY, endpoint: vsl }).catch((e) => e)) as ApprovalRequired;
  assert.equal(err.approvalId, '');
  assert.match(err.message, /approval id \(as the issuer gives it\)/);
});

test('MCP: approval_id is passed through and approval_required comes back as a result', async () => {
  configure({ issuerEndpoint: vsl, issuerToken: BUILD_KEY });
  const call = async (args: Record<string, unknown>) => {
    const reply = (await handle({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'settle', arguments: args } })) as {
      result: { content: { text: string }[]; isError?: boolean };
    };
    return reply.result;
  };
  const args = { payload: PAYLOAD, target_state: 'shipped', condition: { on: 'goods received' }, parties: OPTIONS.parties, idempotency_key: 'k-7' };
  steps = [approvalRequired(`${origin}/approvals/apv_123`)];
  const first = JSON.parse((await call(args)).content[0].text);
  assert.equal(first.settled, false);
  assert.equal(first.approval_required, true);
  assert.equal(first.approval_id, 'apv_123');
  assert.equal(first.idempotency_key, 'k-7');
  assert.equal(first.estimated_cost_credits, 40);
  assert.equal(first.approval_url, undefined); // a URL is issuer text: quoted under user_text, not beside the guidance
  assert.equal(first.user_text.approval_url, `${origin}/approvals/apv_123`);
  assert.match(first.next_step, /same idempotency_key and approval_id/); // this server's own sentence, in place

  steps = [{ status: 201, body: VSL_OK }];
  const second = JSON.parse((await call({ ...args, approval_id: 'apv_123' })).content[0].text);
  assert.equal(second.settled, true);
  assert.equal(seen.at(-1)!.approval, 'apv_123');
  assert.equal(seen.at(-1)!.body, seen[0].body);

  const bad = await call({ ...args, approval_id: 'no spaces allowed' });
  assert.equal(bad.isError, true);
  configure({});
});
