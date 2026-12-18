#!/usr/bin/env node
/**
 * The `sdcreceipt-ts` command.
 *
 *   sdcreceipt-ts verify RECEIPT --issuer-keys FILE [--party-keys FILE]... [--schema FILE]
 *                        [--governance FILE] [--payload FILE] [--chain DIR]
 *   sdcreceipt-ts settle PAYLOAD --target-state S --condition JSON --party URI --party URI
 *                        [--current-state S] [--previous ID] [--endpoint URL] [--out FILE]
 *   sdcreceipt-ts condition RECORD --cluster CT_ID [--out FILE] [--canonical]
 *   sdcreceipt-ts mcp [--key FILE --key-id URI --issuer-keys FILE...] [--endpoint URL [--token T]]
 *
 * With no command, or with `mcp`, the MCP stdio server starts: an MCP registry client runs
 * `npx sdcreceipt-ts mcp`. Key documents are given in a role on the command line, never taken from
 * the Receipt, as sdcreceipt's own command does.
 */
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { ConditionError, conditionHash, project } from './condition.js';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { strictParse } from './json.js';
import { assembleKeys, KeyError, type Role } from './keys.js';
import { configureFromOptions, runStdio, SERVER_VERSION } from './mcp.js';
import { ApprovalRequired, checkApprovalId, checkIdempotencyKey, DEFAULT_ENDPOINT, newIdempotencyKey, payloadCurrentState, settle, SettleError, SettleRejected, splitResponse } from './settle.js';
import { verify, verifyChain } from './verify.js';

const USAGE = `usage: sdcreceipt-ts [mcp | verify | settle | condition | --version | --help]

  verify RECEIPT --issuer-keys FILE [--party-keys FILE]... [--schema FILE] [--governance FILE] [--payload FILE] [--chain DIR]
      Run every check of the VSL verification procedure. Exit 0 VERIFIED, 1 NOT VERIFIED, 2 usage.
      --chain: the earlier Receipts held (a directory of *.json, or one file); previous_hash is followed to the head.
  settle PAYLOAD --target-state S --condition JSON --party URI --party URI [--current-state S] [--previous ID]
         [--endpoint URL] [--idempotency-key KEY] [--approval-id ID] [--out FILE]
      Ask a VSL issuer to issue a Receipt. Needs a token in SDCRECEIPT_TOKEN (a run key settles on the run-time API).
      Writes the Receipt to --out or stdout.
      --idempotency-key: a repeated request with the same key returns the first response (default: a new key per run).
      --approval-id: a charge a person has approved; run the same command with the same key and this id.
  condition RECORD --cluster CT_ID [--out FILE] [--canonical]
      Project a Settlement Condition record (sdc-settlement-condition/1) and print its condition_hash. Does not validate
      the record. --out writes the projection, to settle with as --condition; --canonical prints its RFC 8785 text too.
  mcp [--key FILE --key-id URI --issuer-keys FILE...] [--endpoint URL [--token T]]
      The MCP stdio server (JSON-RPC 2.0 on stdin). With a key, an identity and the issuer's key document (each
      Receipt is checked against it before signing) it can sign triggers; with an
      issuer endpoint and a token (--token or SDCRECEIPT_TOKEN) it can settle.
`;

const readJson = (path: string, what: string) => {
  try {
    return strictParse(readFileSync(path, 'utf8'));
  } catch (e) {
    throw new UsageError(`${what} ${path}: ${(e as Error).message}`);
  }
};

class UsageError extends Error {}

async function cmdVerify(argv: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      'issuer-keys': { type: 'string', multiple: true },
      'party-keys': { type: 'string', multiple: true },
      schema: { type: 'string' },
      governance: { type: 'string' },
      payload: { type: 'string' },
      chain: { type: 'string' },
    },
  });
  if (positionals.length !== 1) throw new UsageError('verify takes one Receipt file');
  if (!values['issuer-keys']?.length) {
    throw new UsageError(
      "--issuer-keys FILE is required: the issuer's published key document " +
        '(https://sdcstudio.axius-sdc.com/.well-known/sdcstudio-signing-keys.json for SDCStudio). Never take a key from a location inside the Receipt.',
    );
  }
  const documents: { role: Role; document: unknown; source: string }[] = [];
  for (const [role, files] of [['issuer', values['issuer-keys']], ['party', values['party-keys'] ?? []]] as const) {
    for (const f of files) documents.push({ role, document: readJson(f, `${role} key document`), source: f });
  }
  let keys;
  try {
    keys = await assembleKeys(documents);
  } catch (e) {
    if (e instanceof KeyError) throw new UsageError(e.message);
    throw e;
  }
  // The issuer's settle and status answers carry the Receipt under `receipt`; that is what is verified.
  const { receipt, meta } = splitResponse(readJson(positionals[0], 'Receipt') as Record<string, unknown>);
  if (Object.keys(meta).length) process.stderr.write(`read the Receipt out of the issuer's response (${Object.keys(meta).sort().join(', ')})\n`);
  const evidence = {
    ...keys,
    schema: values.schema ? (readJson(values.schema, 'schema') as object) : undefined,
    governanceReceipt: values.governance ? (readJson(values.governance, 'governance Receipt') as Record<string, unknown>) : undefined,
    payload: values.payload ? new Uint8Array(readFileSync(values.payload)) : undefined,
  };
  let result;
  if (values.chain === undefined) {
    result = await verify(receipt, evidence);
  } else {
    // Earlier Receipts are parameters, like keys: read from what the operator holds, never fetched.
    const self = resolve(positionals[0]);
    const held = chainFiles(values.chain)
      .filter((f) => resolve(f) !== self)
      .map((f) => {
        const doc = readJson(f, 'chain Receipt');
        return typeof doc === 'object' && doc !== null && !Array.isArray(doc) ? splitResponse(doc as Record<string, unknown>).receipt : doc;
      });
    result = await verifyChain(receipt, { ...evidence, held });
  }
  process.stdout.write(`${result}\n`);
  if (result.ok) {
    process.stdout.write('\nVERIFIED\n');
    return 0;
  }
  process.stdout.write(`\nNOT VERIFIED - ${result.failures.length} check(s) failed\n`);
  return 1;
}

/** The Receipt files `--chain` names: every `*.json` in a directory, or the one file. */
function chainFiles(path: string): string[] {
  let stat;
  try {
    stat = statSync(path);
  } catch {
    throw new UsageError(`--chain ${path} is neither a directory nor a file. Give the folder of earlier Receipts you hold, or one Receipt.`);
  }
  if (stat.isFile()) return [path];
  if (!stat.isDirectory()) throw new UsageError(`--chain ${path} is neither a directory nor a file.`);
  return readdirSync(path)
    .filter((f) => f.endsWith('.json'))
    .sort()
    .map((f) => join(path, f))
    .filter((f) => statSync(f).isFile());
}

async function cmdSettle(argv: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      'target-state': { type: 'string' },
      'current-state': { type: 'string' },
      condition: { type: 'string' },
      party: { type: 'string', multiple: true },
      previous: { type: 'string' },
      endpoint: { type: 'string' },
      'idempotency-key': { type: 'string' },
      'approval-id': { type: 'string' },
      out: { type: 'string' },
    },
  });
  if (positionals.length !== 1) throw new UsageError('settle takes one payload file (the SDC4 XML instance)');
  // Never a flag: a token on the command line lands in shell history and the process list.
  const token = process.env.SDCRECEIPT_TOKEN ?? '';
  if (!token) throw new UsageError('issuing needs a token in SDCRECEIPT_TOKEN. Everything else here does not.');
  if (!values['target-state']) throw new UsageError('--target-state is required');
  let condition: unknown;
  try {
    condition = strictParse(values.condition ?? '');
  } catch (e) {
    throw new UsageError(`--condition must be a JSON object: ${(e as Error).message}`);
  }
  if (typeof condition !== 'object' || condition === null || Array.isArray(condition)) throw new UsageError('--condition must be a JSON object');

  let payload: string;
  try {
    payload = readFileSync(positionals[0], 'utf8');
  } catch (e) {
    throw new UsageError(`no payload at ${positionals[0]}: ${(e as Error).message}`);
  }
  // The payload's own <current-state> is the default, because the issuer treats it as authoritative.
  const declared = payloadCurrentState(payload);
  const currentState = values['current-state'] || declared;
  if (values['current-state'] && declared && values['current-state'] !== declared) {
    process.stderr.write(
      `warning: --current-state ${JSON.stringify(values['current-state'])} differs from the payload's <current-state> ` +
        `${JSON.stringify(declared)}; the issuer treats the payload as authoritative.\n`,
    );
  }
  // One key per run, reused by every retry inside settle(). Given with --idempotency-key, running the
  // same command again returns the first response.
  let idempotencyKey: string;
  let approvalId: string | undefined;
  try {
    idempotencyKey = values['idempotency-key'] !== undefined ? checkIdempotencyKey(values['idempotency-key']) : newIdempotencyKey();
    approvalId = values['approval-id'] !== undefined ? checkApprovalId(values['approval-id']) : undefined;
  } catch (e) {
    throw new UsageError((e as Error).message);
  }
  let answer: Record<string, unknown>;
  try {
    answer = await settle(payload, {
      endpoint: values.endpoint ?? DEFAULT_ENDPOINT,
      token,
      currentState,
      targetState: values['target-state'],
      condition: condition as Record<string, unknown>,
      parties: values.party ?? [],
      previousReceiptId: values.previous,
      idempotencyKey,
      approvalId,
    });
  } catch (e) {
    if (e instanceof SettleRejected) {
      process.stderr.write(`${e.explain()}\n`);
      return 1;
    }
    // Not a usage error: the command was right and needs a person's approval first.
    if (e instanceof ApprovalRequired) {
      process.stderr.write(`${e.message}\n`);
      return 1;
    }
    if (e instanceof SettleError) throw new UsageError(e.message);
    throw e;
  }
  const { receipt, meta } = splitResponse(answer);
  const decision = (meta.governance as { decision?: string } | undefined)?.decision ?? (receipt.governance as { decision?: string } | undefined)?.decision;
  const text = JSON.stringify(receipt, null, 2) + '\n';
  if (values.out) {
    const { writeFileSync } = await import('node:fs');
    writeFileSync(values.out, text);
    process.stderr.write(`Receipt ${String(receipt.receipt_id ?? '')} written to ${values.out}\n`);
  } else process.stdout.write(text);
  if (decision === 'DENY') {
    process.stderr.write('The issuer refused this transition (DENY). The Receipt records the refusal and accepts no triggers.\n');
    return 1;
  }
  return 0;
}

function cmdCondition(argv: string[]): number {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: { cluster: { type: 'string' }, out: { type: 'string' }, canonical: { type: 'boolean' } },
  });
  if (positionals.length !== 1) throw new UsageError('condition takes one record file (the Settlement Condition governed record)');
  if (!values.cluster) throw new UsageError('--cluster (the Settlement Condition cluster ct_id) is required');
  let digest: string, canon: Uint8Array, data: Uint8Array;
  try {
    data = new Uint8Array(readFileSync(positionals[0]));
    [digest, canon] = conditionHash(data, values.cluster);
  } catch (e) {
    if (e instanceof ConditionError || (e as NodeJS.ErrnoException).code) {
      process.stderr.write(`sdcreceipt-ts: ${(e as Error).message}\n`);
      return 2;
    }
    throw e;
  }
  if (values.out) writeFileSync(values.out, JSON.stringify(project(data, values.cluster), null, 2) + '\n');
  if (values.canonical) process.stdout.write(new TextDecoder().decode(canon) + '\n');
  process.stdout.write(`${digest}\n`);
  process.stderr.write(
    'Hash only a record that validates against its published model (sdcvalidator); this command does not validate it. ' +
      'Settle with the projection as the condition (--out FILE, then settle --condition "$(cat FILE)") and the issuer derives the same hash.\n',
  );
  return 0;
}

async function main(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;
  if (command === undefined || command === 'mcp') {
    const { values } = parseArgs({
      args: rest,
      options: {
        key: { type: 'string' },
        'key-id': { type: 'string' },
        'issuer-keys': { type: 'string', multiple: true },
        endpoint: { type: 'string' },
        token: { type: 'string' },
      },
    });
    await configureFromOptions({
      key: values.key,
      keyId: values['key-id'],
      issuerKeys: values['issuer-keys'],
      endpoint: values.endpoint,
      token: values.token,
    });
    if (command === undefined && process.stdin.isTTY) {
      process.stderr.write('sdcreceipt-ts: MCP server reading JSON-RPC 2.0 on stdin (--help for options, Ctrl-D to stop)\n');
    }
    await runStdio();
    return 0;
  }
  if (command === 'verify') return cmdVerify(rest);
  if (command === 'settle') return cmdSettle(rest);
  if (command === 'condition') return cmdCondition(rest);
  if (command === '--version' || command === '-v') {
    process.stdout.write(`${SERVER_VERSION}\n`);
    return 0;
  }
  process.stdout.write(USAGE);
  return command === '--help' || command === '-h' ? 0 : 2;
}

try {
  process.exitCode = await main(process.argv.slice(2));
} catch (e) {
  process.stderr.write(`error: ${(e as Error).message}\n`);
  process.exitCode = 2;
}
