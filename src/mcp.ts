/**
 * MCP stdio server for sdcreceipt-ts (sdcreceipt `mcp_server`, Node only: it reads the signing key).
 *
 * A raw JSON-RPC 2.0 stdio server, one JSON object per line, with no MCP SDK dependency, as
 * sdcreceipt's own server is built. Four tools:
 * - verify_receipt: every check, no network, no account; the caller supplies the key documents;
 * - sign_trigger: offered only when the server was started with a key, an identity and the issuer's
 *   key document, which each Receipt is checked against before signing;
 * - settle: offered only when the server was started with an issuer endpoint and a token;
 * - condition_hash: a Settlement Condition record's projection and condition_hash; local, always offered.
 *
 * Its rules are sdcreceipt's:
 * - No tool takes a URL as an argument. `settle` reaches the network, and its endpoint is fixed at
 *   start-up exactly like the key, so it can only reach the issuer an operator chose.
 * - The signing key and the identity it signs as are bound at start-up, never passed per call, so
 *   the key stays out of the conversation and a caller cannot choose who this server signs as.
 * - A signed trigger is returned, never submitted. Posting it is for whoever owns submission.
 */
import { readFileSync } from 'node:fs';
import Ajv2020 from 'ajv/dist/2020.js';
import { ConditionError, conditionHash, project } from './condition.js';
import { strictParse } from './json.js';
import { KeyError, KeySet, loadKeySet } from './keys.js';
import { loadPrivateKey, PartyError, signTrigger } from './party.js';
import { errorText, withNotice } from './quote.js';
import { ApprovalRequired, checkApprovalId, checkEndpoint, checkIdempotencyKey, newIdempotencyKey, settle, SettleError, SettleRejected, splitResponse } from './settle.js';
import { CHAIN_CEILING, verify, verifyChain } from './verify.js';

export const SERVER_NAME = 'sdcreceipt-ts';
export const SERVER_VERSION = '4.6.0';
/** Newest revision implemented; `initialize` negotiates rather than asserting. */
export const MCP_PROTOCOL_VERSION = '2025-11-25';
export const SUPPORTED_PROTOCOL_VERSIONS = ['2025-06-18', '2025-11-25'];

export interface ServerConfig {
  /** PKCS#8 PEM text of the party key to sign triggers with. */
  signingKeyPem?: string;
  /** The party key_id this server signs as. */
  signingKeyId?: string;
  /** The issuer's key document(s). sign_trigger checks a Receipt against these before signing, and is offered only when they are set. */
  issuerKeys?: KeySet;
  /** The VSL issuer's settle URL. */
  issuerEndpoint?: string;
  /** The API token for that issuer. */
  issuerToken?: string;
}

let config: ServerConfig = {};

/** Bind the signing identity. Called once, at start-up; never from a tool argument. */
export function configure(c: ServerConfig): void {
  config = { ...c };
}

class ToolError extends Error {}

/**
 * Ceilings on the optional verify_receipt evidence. The schema is a JSON Schema a few KiB long; the
 * payload is one governed record. Anything far larger is refused before it is compiled or hashed.
 */
export const SCHEMA_MAX_BYTES = 256 * 1024;
export const PAYLOAD_MAX_BYTES = 16 * 1024 * 1024;

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

export const TOOLS = [
  {
    name: 'verify_receipt',
    description:
      'Verify a VSL Settlement Receipt. Reports every check it runs, including the ones that passed, rather than stopping at the ' +
      'first failure. Which checks run depends on the evidence supplied: the schema check needs `schema`, the payload_hash check ' +
      'needs `payload`, the trigger check needs `party_keys`, the governance binding needs `governance_receipt`, and the chain ' +
      'needs `chain`. Each is optional, and the result names the ones that did not run (schema_checked, payload_checked, ' +
      'trigger_signatures_checked, governance_checked, chain_checked), so an unrun check is never read as a passed one. ' +
      'Requires no network and no account: the issuer key document is supplied by the caller. ' +
      'Use this to decide whether a Receipt you were sent is trustworthy before acting on it.',
    inputSchema: {
      type: 'object',
      properties: {
        receipt: { type: 'object', description: 'The Settlement Receipt document to verify.' },
        issuer_keys: {
          type: 'object',
          description: "The issuer's published key document, as JSON. Either the key-set shape with a `keys` array, or a did:web DID document.",
        },
        party_keys: {
          type: ['object', 'array'],
          items: { type: 'object' },
          description:
            'Optional. A party key document, or an array of them (one per party; links in one chain can have different parties), to verify triggers. ' +
            'A key_id two documents claim is refused. Omitting it skips the trigger check, which is honest when the keys are not held; the result says so.',
        },
        governance_receipt: { type: 'object', description: 'Optional. The governance Receipt, if held.' },
        schema: {
          type: 'object',
          description:
            "Optional. The published Settlement Receipt JSON Schema for the Receipt's version (settlement-receipt-<version>.schema.json), " +
            "as JSON. When given, the Receipt's shape is checked against it first, as the CLI's --schema does. Use the published " +
            'schema from a source you trust, never one that came with the Receipt or from its sender: a loose schema such as {} ' +
            'passes this check, so the check is only as good as where the schema came from. Never fetched: ' +
            `references are not resolved over the network. At most ${SCHEMA_MAX_BYTES / 1024} KiB.`,
        },
        payload: {
          type: 'string',
          description:
            'Optional. The payload the Receipt settled (the SDC4 XML instance), as text. It is hashed as its UTF-8 bytes, exactly as ' +
            "given, and compared with payload_hash, as the CLI's --payload does with the file's bytes. Pass the text unchanged: a " +
            're-indented or re-encoded copy hashes differently. A payload that is not UTF-8 cannot be passed this way; use the CLI. ' +
            `At most ${PAYLOAD_MAX_BYTES / (1024 * 1024)} MiB.`,
        },
        chain: {
          type: 'array',
          items: { type: 'object' },
          maxItems: CHAIN_CEILING,
          description:
            'Optional. Earlier Receipts you hold. When given, previous_hash is followed back to the head and every Receipt on the way runs the full ' +
            'procedure; an empty array is still a chain, with nothing held. Never fetched: only what you pass is used.',
        },
      },
      required: ['receipt', 'issuer_keys'],
    },
  },
  {
    name: 'sign_trigger',
    description:
      'Sign a trigger for a settlement, as the single identity this server was started with. The Receipt is first checked ' +
      "against the issuer's key document given at start-up: one that does not verify, or whose decision is DENY, is refused. " +
      'Signs {condition_hash, receipt_id}, ' +
      'which is fixed before either party signs, so parties can sign alone and in any order while the signature cannot be replayed ' +
      'into another settlement. The identity is not selectable per call: it is whichever --key-id the operator configured, and it ' +
      'must be one of the Receipt\'s listed parties. Returns the signed trigger WITHOUT submitting it: submission is not exposed here.',
    inputSchema: {
      type: 'object',
      properties: { receipt: { type: 'object', description: "The Receipt whose settlement is being triggered, bare or in the issuer's response." } },
      required: ['receipt'],
      additionalProperties: false,
    },
  },
  {
    name: 'settle',
    description:
      'Ask the configured VSL issuer to validate, govern, attest and sign one exchange, returning a Settlement Receipt. This is ' +
      'the one tool here that needs an account, and it posts only to the endpoint this server was started with (with a run ' +
      "key, to the run-time settle on that endpoint's host). If the " +
      "transition is refused, the result carries the transitions that would have been accepted and the model's full workflow, " +
      'so a second attempt can be informed rather than guessed.',
    inputSchema: {
      type: 'object',
      properties: {
        payload: { type: 'string', description: 'The SDC4 XML instance to settle, as text.' },
        current_state: { type: 'string', description: "The workflow state the payload is in. Defaults to the payload's own <current-state>." },
        target_state: { type: 'string', description: 'The state being transitioned to.' },
        condition: {
          type: 'object',
          description: 'The release condition. The issuer hashes it and never stores it, so it may hold terms neither party wants published.',
        },
        parties: {
          type: 'array',
          items: { type: 'string' },
          minItems: 2,
          description:
            'At least two key_id URIs, each controlled by its party (https://... or did:web:...). That control is what lets a ' +
            'verifier check a signature without asking the issuer.',
        },
        previous_receipt_id: { type: 'string', description: 'Optional. Chain onto an earlier settlement.' },
        idempotency_key: {
          type: 'string',
          description:
            'Optional, 1 to 255 printable ASCII characters. Sent as the Idempotency-Key header: a repeated request with the same ' +
            'key returns the first response. Supply your own so a retry of this call can reuse it; generated when omitted, and ' +
            'returned in the result and in any error after the retries run out.',
        },
        approval_id: {
          type: 'string',
          description:
            'Optional. When a settle costs more than the key\'s approval threshold, the result says approval_required, nothing is ' +
            'spent, and a person approves it signed in at the issuer. Then call again with the same arguments, the same ' +
            'idempotency_key and this approval_id. Never approve on the person\'s behalf.',
        },
      },
      required: ['payload', 'target_state', 'condition', 'parties'],
    },
  },
  {
    name: 'condition_hash',
    description:
      'Project a Settlement Condition record (a governed record, as XML) to sdc-settlement-condition/1 and return the projection, ' +
      'its RFC 8785 bytes and condition_hash. Local: no network. Does not validate the record; validate it against its published ' +
      'model first. Settle with the projection as the condition and the issuer derives the same hash.',
    inputSchema: {
      type: 'object',
      properties: {
        record: { type: 'string', description: 'The Settlement Condition governed record, as XML.' },
        cluster: { type: 'string', description: "The Settlement Condition cluster's ct_id in the model." },
      },
      required: ['record', 'cluster'],
    },
  },
];

/** A tool argument that must be a JSON object, checked before anything runs (Lee, F-03). */
function requireObject(args: Record<string, unknown>, name: string, optional = false): Record<string, unknown> | undefined {
  const v = args[name];
  if ((v === undefined || v === null) && optional) return undefined;
  if (!isObject(v)) throw new ToolError(`\`${name}\` must be a JSON object.`);
  return v;
}

/** A bare Receipt, or the issuer's envelope around one. */
const receiptOf = (value: Record<string, unknown>) => splitResponse(value).receipt;

async function keys(document: Record<string, unknown>) {
  try {
    return await loadKeySet(document);
  } catch (e) {
    if (e instanceof KeyError) throw new ToolError(e.message);
    throw e;
  }
}

/**
 * One party key document or an array of them, assembled as the command line does: with
 * `addDocument`, never last-wins, so a later document cannot replace a key or clear a revocation
 * an earlier one published (Lee, 4.3.x review, F-02).
 */
async function partyKeySet(value: unknown): Promise<KeySet | undefined> {
  if (value === undefined || value === null || (Array.isArray(value) && !value.length)) return undefined;
  const documents = Array.isArray(value) ? value : [value];
  const set = new KeySet();
  for (const [i, document] of documents.entries()) {
    if (!isObject(document)) throw new ToolError('`party_keys` must be a JSON object or an array of objects.');
    try {
      set.addDocument(await loadKeySet(document), `party document ${i}`);
    } catch (e) {
      if (e instanceof KeyError) throw new ToolError(e.message);
      throw e;
    }
  }
  return set;
}

/**
 * The published Receipt JSON Schema, or undefined when none was given. Checked here as an argument
 * before verify() compiles it: a schema that is not a valid JSON Schema, or an $async one whose answer
 * would be a Promise, is the caller's mistake and gets a sentence.
 */
function schemaOf(args: Record<string, unknown>): Record<string, unknown> | undefined {
  const schema = requireObject(args, 'schema', true);
  if (schema === undefined) return undefined;
  const size = new TextEncoder().encode(JSON.stringify(schema)).length;
  if (size > SCHEMA_MAX_BYTES) throw new ToolError(`\`schema\` is ${size} bytes; at most ${SCHEMA_MAX_BYTES} are read.`);
  const ajv = new Ajv2020({ strict: false, validateFormats: false });
  if (!ajv.validateSchema(schema)) {
    throw new ToolError(`\`schema\` is not a valid JSON Schema: ${ajv.errorsText(ajv.errors)}`);
  }
  if ('$async' in schema) throw new ToolError('`schema` is asynchronous ($async); the published schemas are not, and its answer would not be a verdict.');
  return schema;
}

/** The payload as the bytes payload_hash commits to, or undefined. A JSON argument carries text, taken as UTF-8. */
function payloadOf(args: Record<string, unknown>): Uint8Array | undefined {
  const value = args.payload;
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'string') throw new ToolError('`payload` must be the payload as a string of text.');
  // TextEncoder would quietly replace a lone surrogate with U+FFFD and hash a different payload.
  // In u-mode a surrogate pair is one code point, so this matches only an unpaired half.
  if (/[\uD800-\uDFFF]/u.test(value)) throw new ToolError('`payload` is not valid Unicode text (it holds a lone surrogate).');
  const data = new TextEncoder().encode(value);
  if (data.length > PAYLOAD_MAX_BYTES) throw new ToolError(`\`payload\` is ${data.length} bytes; at most ${PAYLOAD_MAX_BYTES} are read.`);
  return data;
}

/** The held earlier Receipts, or undefined when no chain was asked for. An empty array is still a chain. */
function chainOf(args: Record<string, unknown>): Record<string, unknown>[] | undefined {
  if (args.chain === undefined || args.chain === null) return undefined;
  const chain = args.chain;
  if (!Array.isArray(chain) || !chain.every(isObject)) throw new ToolError('`chain` must be an array of Receipt objects.');
  if (chain.length > CHAIN_CEILING) throw new ToolError(`\`chain\` holds ${chain.length} Receipts; at most ${CHAIN_CEILING} are read.`);
  return chain.map((r) => receiptOf(r as Record<string, unknown>));
}

export const HANDLERS: Record<string, (args: Record<string, unknown>) => Promise<unknown>> = {
  async condition_hash(args) {
    if (typeof args.record !== 'string' || typeof args.cluster !== 'string') {
      throw new ToolError('`record` (XML text) and `cluster` (a ct_id) are required strings.');
    }
    try {
      const [digest, canon] = conditionHash(args.record, args.cluster);
      return { condition_hash: digest, canonical: new TextDecoder().decode(canon), projection: project(args.record, args.cluster) };
    } catch (e) {
      if (e instanceof ConditionError) throw new ToolError(e.message);
      throw e;
    }
  },
  async verify_receipt(args) {
    const receipt = receiptOf(requireObject(args, 'receipt')!);
    const issuerKeys = await keys(requireObject(args, 'issuer_keys')!);
    const partyKeys = await partyKeySet(args.party_keys);
    const both = [...issuerKeys.keys()].filter((k) => partyKeys?.has(k)).sort();
    if (both.length) {
      throw new ToolError(`key_id ${JSON.stringify(both[0])} appears in both the issuer and a party document. One key has one role; refusing to guess which.`);
    }
    const governanceReceipt = requireObject(args, 'governance_receipt', true);
    const schema = schemaOf(args);
    const payload = payloadOf(args);
    const evidence = { issuerKeys, partyKeys, governanceReceipt, schema, payload };
    const chain = chainOf(args);
    const result = chain === undefined ? await verify(receipt, evidence) : await verifyChain(receipt, { ...evidence, held: chain });
    return {
      verified: result.ok,
      checks: result.checks.map((c) => ({ name: c.name, passed: c.passed, detail: c.detail })),
      failures: result.failures.map((c) => c.name),
      // Named so a reader cannot mistake an unrun check for a passed one.
      trigger_signatures_checked: partyKeys !== undefined,
      schema_checked: schema !== undefined,
      payload_checked: payload !== undefined,
      governance_checked: governanceReceipt !== undefined,
      chain_checked: chain !== undefined,
    };
  },

  async sign_trigger(args) {
    if (!config.signingKeyPem || !config.signingKeyId) {
      throw new ToolError('This server was started without a signing key, so it can verify but not sign. Restart it with --key <path> --key-id <uri>.');
    }
    if (!config.issuerKeys?.size) {
      throw new ToolError(
        "This server was started without the issuer's key document, so it cannot check a Receipt before signing and will not sign. " +
          'Restart it with --issuer-keys <file>.',
      );
    }
    // Refused rather than ignored: the identity is the operator's decision, made once at start-up.
    if (args.key_id !== undefined && args.key_id !== config.signingKeyId) {
      throw new ToolError(
        `This server signs as ${config.signingKeyId} and the identity is not selectable per call, so it will not sign as ${String(args.key_id)}. ` +
          'Start a second server with --key-id if you hold that party\'s key.',
      );
    }
    let key: CryptoKey;
    try {
      key = await loadPrivateKey(config.signingKeyPem);
    } catch {
      // Without the path or the key: an error message is part of the conversation (Lee, F-11).
      throw new ToolError('The signing key this server was started with can no longer be read. The operator should check the server\'s --key.');
    }
    try {
      const { receipt, meta } = splitResponse(requireObject(args, 'receipt')!);
      // The envelope's own decision is not signed, so it can only add a refusal. The settle response
      // carries it under governance, the status response at the top.
      const governance = isObject(meta.governance) ? meta.governance : {};
      if (governance.decision === 'DENY' || meta.decision === 'DENY') {
        throw new ToolError("Not signing: the issuer's response says the decision is DENY, and a DENY Receipt accepts no triggers.");
      }
      const trigger = await signTrigger(key, receipt, config.signingKeyId, { issuerKeys: config.issuerKeys });
      return {
        trigger,
        submitted: false,
        next_step: 'Not submitted. This server does not reach the network by design. POST this to the VSL trigger endpoint yourself, or hand it to whatever owns submission.',
      };
    } catch (e) {
      if (e instanceof PartyError) throw new ToolError(e.message);
      throw e;
    }
  },

  async settle(args) {
    if (!config.issuerEndpoint || !config.issuerToken) {
      throw new ToolError('This server was started without an issuer, so it can verify and sign but not settle. Restart it with --endpoint <url> and a token.');
    }
    if (typeof args.payload !== 'string') throw new ToolError('`payload` must be the SDC4 XML instance as a string.');
    if (typeof args.target_state !== 'string') throw new ToolError('`target_state` must be a string.');
    if (args.current_state !== undefined && typeof args.current_state !== 'string') throw new ToolError('`current_state` must be a string.');
    if (!isObject(args.condition)) throw new ToolError('`condition` must be a JSON object.');
    if (!Array.isArray(args.parties) || !args.parties.every((p) => typeof p === 'string')) {
      throw new ToolError('`parties` must be an array of key_id strings.');
    }
    if (args.previous_receipt_id !== undefined && typeof args.previous_receipt_id !== 'string') {
      throw new ToolError('`previous_receipt_id` must be a string.');
    }
    if (args.idempotency_key !== undefined && typeof args.idempotency_key !== 'string') {
      throw new ToolError('`idempotency_key` must be a string.');
    }
    if (args.approval_id !== undefined && typeof args.approval_id !== 'string') {
      throw new ToolError('`approval_id` must be a string.');
    }
    let key: string;
    let approvalId: string | undefined;
    try {
      key = args.idempotency_key ? checkIdempotencyKey(args.idempotency_key) : newIdempotencyKey();
      approvalId = args.approval_id !== undefined ? checkApprovalId(args.approval_id) : undefined;
    } catch (e) {
      throw new ToolError((e as Error).message);
    }
    let answer: Record<string, unknown>;
    try {
      answer = await settle(args.payload, {
        endpoint: config.issuerEndpoint,
        token: config.issuerToken,
        currentState: args.current_state as string | undefined,
        targetState: args.target_state,
        condition: args.condition,
        parties: args.parties as string[],
        previousReceiptId: args.previous_receipt_id as string | undefined,
        idempotencyKey: key,
        approvalId,
      });
    } catch (e) {
      // Nothing was spent; a person approves, then the same call runs again with the approval id.
      if (e instanceof ApprovalRequired) {
        const result: Record<string, unknown> = {
          settled: false,
          approval_required: true,
          pending: e.pending,
          idempotency_key: key,
          approval_id: e.approvalId,
          estimated_cost_credits: e.estimatedCostCredits,
          approval_threshold_credits: e.approvalThresholdCredits,
        };
        // Offered only when it is on the issuer's own host. This server's own sentence stays apart from it.
        if (e.approvalUrlOnIssuer) result.approval_url = e.approvalUrl;
        result.next_step = e.pending
          ? 'Not approved yet, and nothing was spent. When the person has approved it, call settle again with the same ' +
            'arguments, the same idempotency_key and approval_id.'
          : 'Nothing was spent. Show the person estimated_cost_credits; a person approves it, signed in at the issuer ' +
            "(approval_url, offered only when it is on the issuer's host). Then call settle again with the same arguments, " +
            'the same idempotency_key and approval_id. Never approve it on their behalf.';
        return result;
      }
      // A refused transition is the recoverable failure: returned as a result, so the calling model
      // sees the states that would work, not only a sentence.
      if (e instanceof SettleRejected) {
        return {
          settled: false,
          rejected: true,
          error: e.message,
          idempotency_key: key,
          current_state: e.currentState,
          allowed_transitions: e.allowed,
          workflow: e.workflow,
          model_defines_workflow_states: e.definesStates,
          hint: e.hint,
        };
      }
      if (e instanceof SettleError) throw new ToolError(e.message);
      throw e;
    }
    // The signed Receipt is what verify_receipt and sign_trigger take. A DENY is issued and signed
    // but accepts no triggers, so the decision is surfaced beside it.
    const { receipt, meta } = splitResponse(answer);
    const governance = (isObject(meta.governance) ? meta.governance : {}) as Record<string, unknown>;
    const inReceipt = (isObject(receipt.governance) ? receipt.governance : {}) as Record<string, unknown>;
    const result: Record<string, unknown> = {
      settled: true,
      idempotency_key: key,
      receipt,
      decision: governance.decision ?? inReceipt.decision ?? null,
      settleable: governance.settleable ?? null,
    };
    if (meta.wallet) result.wallet = meta.wallet;
    if (result.decision === 'DENY') {
      result.hint = governance.hint ?? 'The issuer refused this transition. The Receipt records the refusal and accepts no triggers.';
      result.allowed_transitions = governance.allowed_transitions ?? [];
      result.workflow = governance.workflow ?? [];
    }
    return result;
  },
};

const response = (id: unknown, result: unknown) => ({ jsonrpc: '2.0', id, result });
const failure = (id: unknown, code: number, message: string) => ({ jsonrpc: '2.0', id, error: { code, message } });
const toolResult = (text: string, isError = false) => (isError ? { content: [{ type: 'text', text }], isError: true } : { content: [{ type: 'text', text }] });

/** Answer one JSON-RPC request; null for a notification. A malformed shape gets -32600, never a crash. */
export async function handle(request: unknown): Promise<object | null> {
  if (!isObject(request)) return failure(null, -32600, 'Invalid Request: a JSON-RPC request is an object');
  const { id = null, method = '', params = {} } = request as { id?: unknown; method?: unknown; params?: unknown };
  if (!(typeof id === 'string' || typeof id === 'number' || id === null)) return failure(null, -32600, 'Invalid Request: id must be a string, a number or null');
  if (typeof method !== 'string') return failure(id, -32600, 'Invalid Request: method must be a string');
  const p = params ?? {};
  if (!isObject(p)) return failure(id, -32600, 'Invalid Request: params must be an object');
  const canSign = Boolean(config.signingKeyPem && config.signingKeyId && config.issuerKeys?.size);
  const canSettle = Boolean(config.issuerEndpoint && config.issuerToken);
  const offered = (tool: string) => tool === 'verify_receipt' || tool === 'condition_hash' || (tool === 'sign_trigger' && canSign) || (tool === 'settle' && canSettle);

  switch (method) {
    case 'initialize': {
      const requested = p.protocolVersion;
      return response(id, {
        protocolVersion: SUPPORTED_PROTOCOL_VERSIONS.includes(requested as string) ? requested : MCP_PROTOCOL_VERSION,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
        instructions:
          'Verify VSL Settlement Receipts and sign settlement triggers, conforming to sdcreceipt. `verify_receipt` and `condition_hash` need no network ' +
          'and no account. `sign_trigger` signs with the key this server was started with and returns the trigger unsubmitted. ' +
          '`settle`, when configured, posts only to the issuer this server was started with. No tool takes a URL. ' +
          (canSign ? `Signing is available as ${config.signingKeyId}. ` : 'No signing key was configured, so signing is unavailable. ') +
          (canSettle ? 'Settling is available.' : 'No issuer was configured, so settling is unavailable.'),
      });
    }
    case 'notifications/initialized':
      return null;
    case 'ping':
      return response(id, {});
    case 'tools/list':
      // Advertise only what this server can do.
      return response(id, { tools: TOOLS.filter((t) => offered(t.name)) });
    case 'tools/call': {
      const { name, arguments: a = {} } = p as { name?: unknown; arguments?: unknown };
      const args = a ?? {};
      if (typeof name !== 'string') return failure(id, -32602, 'Invalid params: name must be a string');
      const handler = HANDLERS[name];
      // sign_trigger with a key but no issuer keys is not listed, yet a call reaches the handler so its
      // refusal can name --issuer-keys.
      const callable = offered(name) || (name === 'sign_trigger' && Boolean(config.signingKeyPem && config.signingKeyId));
      if (!handler || !callable) return failure(id, -32601, `Unknown tool: ${name}`);
      if (!isObject(args)) return response(id, toolResult('Tool execution error: arguments must be a JSON object.', true));
      try {
        // Text that came from the arguments or the issuer is quoted under user_text, behind a notice; see quote.ts.
        return response(id, toolResult(JSON.stringify(withNotice(await handler(args)))));
      } catch (e) {
        // SEP-1303: input and execution failures are tool errors the calling model can read.
        if (e instanceof ToolError) return response(id, toolResult(errorText(e.message), true));
        // Anything else is a defect here, reported without internals.
        return response(
          id,
          toolResult(
            `Tool execution error: the server could not process this input (${(e as Error)?.name ?? 'Error'}). ` +
              'This is a defect worth reporting at https://github.com/SemanticDataCharter/sdcreceipt-ts/issues',
            true,
          ),
        );
      }
    }
    default:
      return id === null ? null : failure(id, -32601, `Method not found: ${method}`);
  }
}

/** Run the server on stdio until stdin closes. Requests are read strictly (duplicate keys refused). */
export async function runStdio(): Promise<void> {
  const { createInterface } = await import('node:readline');
  for await (const raw of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
    const line = raw.trim();
    if (!line) continue;
    let request: unknown;
    try {
      request = strictParse(line);
    } catch (e) {
      process.stdout.write(JSON.stringify(failure(null, -32700, `Parse error: ${(e as Error).message}`)) + '\n');
      continue;
    }
    const out = await handle(request);
    if (out) process.stdout.write(JSON.stringify(out) + '\n');
  }
}

/**
 * Check the start-up options and bind them, so an operator sees a bad key or endpoint at launch,
 * not an agent mid-task. The token comes from `--token` or SDCRECEIPT_TOKEN.
 */
export async function configureFromOptions(o: { key?: string; keyId?: string; issuerKeys?: string[]; endpoint?: string; token?: string }): Promise<void> {
  if (o.key && !o.keyId) throw new Error('--key needs --key-id: a signature is only meaningful with the URI it is attributed to.');
  if (o.keyId && !o.key) throw new Error('--key-id without --key cannot sign anything.');
  const c: ServerConfig = {};
  if (o.key) {
    const pem = readFileSync(o.key, 'utf8');
    await loadPrivateKey(pem);
    c.signingKeyPem = pem;
    c.signingKeyId = o.keyId;
    if (!o.issuerKeys?.length) {
      process.stderr.write(
        "sdcreceipt-ts: --key without --issuer-keys: sign_trigger is not offered, because a Receipt cannot be checked against the issuer's key document before signing.\n",
      );
    }
  }
  if (o.issuerKeys?.length) {
    // Combined as party documents are: a key_id two documents claim is refused, never last-wins.
    const set = new KeySet();
    for (const path of o.issuerKeys) {
      let document: unknown;
      try {
        document = strictParse(readFileSync(path, 'utf8'));
      } catch (e) {
        throw new Error(`issuer key document ${path}: ${(e as Error).message}`);
      }
      set.addDocument(await loadKeySet(document), `issuer document ${path}`);
    }
    c.issuerKeys = set;
  }
  if (o.endpoint) {
    checkEndpoint(o.endpoint);
    const token = o.token || process.env.SDCRECEIPT_TOKEN || '';
    if (!token) throw new Error('--endpoint needs a token: pass --token or set SDCRECEIPT_TOKEN. Issuing is the one thing here that needs an account.');
    c.issuerEndpoint = o.endpoint;
    c.issuerToken = token;
  } else if (o.token) {
    throw new Error('--token without --endpoint has nothing to authenticate to.');
  }
  configure(c);
}
