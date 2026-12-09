/**
 * The MCP verify_receipt tool and the verify command agree on every conformance vector.
 *
 * Both are given the same evidence: the published key documents, the schema for the Receipt's
 * version, the governance Receipt, the payload and any chain the vector names. The command runs as
 * `sdcreceipt-ts verify` does, from files; the tool runs through `tools/call`. Each must report the
 * same failing checks, and those must include the one the manifest names.
 *
 * Until the tool took `schema` and `payload` it ran neither check, so on the schema-break vectors and
 * tampered-payload-hash it reported a different failing check from the command, with the same verdict.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { configure, handle, PAYLOAD_MAX_BYTES, SCHEMA_MAX_BYTES } from '../src/mcp.js';
import { strictParse } from '../src/index.js';

const here = dirname(fileURLToPath(import.meta.url));
const KIT = resolve(process.env.SDCRECEIPT_KIT ?? join(here, '..', '..', 'sdcreceipt', 'tests', 'conformance'));
const DOCS = join(KIT, 'key-documents');
const json = (path: string) => strictParse(readFileSync(path, 'utf8')) as any;
const manifest = json(join(KIT, 'manifest.json'));
const DEFAULT_DOCUMENTS = { issuer: 'issuer.json', party: ['vendor.json', 'partner.json'] };

const call = async (args: unknown) => {
  const r = (await handle({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'verify_receipt', arguments: args } })) as any;
  return { isError: Boolean(r.result?.isError), text: r.result?.content?.[0]?.text as string };
};

function evidence(entry: any) {
  const receipt = json(join(KIT, entry.file));
  const docs = entry.key_documents ?? DEFAULT_DOCUMENTS;
  const withhold: string[] = entry.withhold ?? [];
  return {
    receipt,
    issuer: join(DOCS, docs.issuer),
    party: withhold.includes('party_keys') ? [] : (docs.party ?? []).map((f: string) => join(DOCS, f)),
    schema: join(KIT, `settlement-receipt-${receipt.version}.schema.json`),
    governance: join(KIT, 'governance-receipt.json'),
    payload: join(KIT, 'payload.xml'),
    chain: entry.chain as string[] | undefined,
  };
}

/** The failing check names the verify command prints, one `FAIL  name: detail` line each. */
function cliFailures(entry: any): string[] {
  const ev = evidence(entry);
  const argv = ['verify', join(KIT, entry.file), '--issuer-keys', ev.issuer, '--schema', ev.schema, '--governance', ev.governance, '--payload', ev.payload];
  for (const p of ev.party) argv.push('--party-keys', p);
  if (ev.chain !== undefined) {
    const held = join(mkdtempSync(join(tmpdir(), 'sdcreceipt-parity-')), 'chain');
    mkdirSync(held);
    ev.chain.forEach((name, i) => copyFileSync(join(KIT, name), join(held, `${String(i).padStart(2, '0')}-${basename(name)}`)));
    argv.push('--chain', held);
  }
  const run = spawnSync(process.execPath, ['--import', 'tsx', join(here, '..', 'src', 'cli.ts'), ...argv], { encoding: 'utf8', input: '' });
  assert.ok(run.status === 0 || run.status === 1, `the command stopped before a verdict: ${run.stderr}`);
  return run.stdout
    .split('\n')
    .filter((l) => l.startsWith('FAIL  '))
    .map((l) => l.slice('FAIL  '.length).split(': ')[0])
    .sort();
}

async function mcpResult(entry: any) {
  const ev = evidence(entry);
  const args: Record<string, unknown> = {
    receipt: ev.receipt,
    issuer_keys: json(ev.issuer),
    schema: json(ev.schema),
    governance_receipt: json(ev.governance),
    payload: readFileSync(ev.payload, 'utf8'),
  };
  if (ev.party.length) args.party_keys = ev.party.map((p: string) => json(p));
  if (ev.chain !== undefined) args.chain = ev.chain.map((name) => json(join(KIT, name)));
  const r = await call(args);
  assert.ok(!r.isError, r.text);
  return JSON.parse(r.text);
}

configure({});

test('every vector is covered', () => {
  assert.equal(manifest.vectors.length, 27);
});

for (const entry of manifest.vectors) {
  test(`the MCP tool reports the same failing checks as the command: ${entry.name}`, async () => {
    const cliFailed = cliFailures(entry);
    const out = await mcpResult(entry);
    assert.deepEqual([...out.failures].sort(), cliFailed);
    assert.equal(out.verified, cliFailed.length === 0);
    if (entry.expect === 'valid') assert.deepEqual(cliFailed, []);
    else assert.ok(cliFailed.includes(entry.breaks), `${entry.breaks} not in ${cliFailed}`);
    assert.ok(out.schema_checked && out.payload_checked && out.governance_checked);
  });
}

const base = () => ({ receipt: json(join(KIT, 'valid-settled.json')), issuer_keys: json(join(DOCS, 'issuer.json')) });

test('without schema or payload the result says neither ran', async () => {
  const out = JSON.parse((await call(base())).text);
  assert.equal(out.schema_checked, false);
  assert.equal(out.payload_checked, false);
  assert.ok(!out.checks.some((c: { name: string }) => c.name === 'schema' || c.name === 'payload_hash'));
});

test('a bad schema or payload is refused in words', async () => {
  const cases: [Record<string, unknown>, string][] = [
    [{ schema: 'not an object' }, '`schema` must be a JSON object'],
    [{ schema: { type: 12 } }, 'not a valid JSON Schema'],
    [{ schema: { $async: true, type: 'object' } }, 'asynchronous'],
    [{ schema: { description: 'x'.repeat(SCHEMA_MAX_BYTES + 1) } }, 'at most'],
    [{ payload: { xml: '<a/>' } }, '`payload` must be the payload as a string'],
    [{ payload: '\uD800' }, 'lone surrogate'],
    [{ payload: 'a'.repeat(PAYLOAD_MAX_BYTES + 1) }, 'at most'],
  ];
  for (const [bad, words] of cases) {
    const r = await call({ ...base(), ...bad });
    assert.ok(r.isError, `${JSON.stringify(bad).slice(0, 60)} was accepted`);
    assert.ok(r.text.includes(words), r.text);
  }
});

test('a schema reference is never fetched: an unresolved $ref fails the schema check', async () => {
  const out = JSON.parse((await call({ ...base(), schema: { $ref: 'https://schema.example/receipt.json' } })).text);
  assert.equal(out.verified, false);
  assert.deepEqual(out.failures, ['schema']);
  assert.ok(JSON.stringify(out).includes('could not be compiled'));
});

test('a repeated key inside the schema is refused when the message is read', () => {
  const run = spawnSync(process.execPath, ['--import', 'tsx', join(here, '..', 'src', 'cli.ts'), 'mcp'], {
    input:
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"verify_receipt",' +
      '"arguments":{"receipt":{},"issuer_keys":{},"schema":{"type":"object","type":"array"}}}}\n',
    encoding: 'utf8',
  });
  const response = JSON.parse(run.stdout.trim());
  assert.equal(response.error.code, -32700);
});

test('the schema description says where the schema must come from', async () => {
  const { TOOLS } = await import('../src/mcp.js');
  const description = (TOOLS[0].inputSchema.properties as any).schema.description as string;
  assert.ok(description.includes('source you trust') && description.includes('never one that came with the Receipt'));
});

test('the command fails the schema check on an invalid pattern rather than stopping', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sdcreceipt-schema-'));
  const path = join(dir, 'schema.json');
  writeFileSync(path, JSON.stringify({ properties: { receipt_id: { pattern: '(' } } }));
  const run = spawnSync(
    process.execPath,
    ['--import', 'tsx', join(here, '..', 'src', 'cli.ts'), 'verify', join(KIT, 'valid-settled.json'), '--issuer-keys', join(DOCS, 'issuer.json'), '--schema', path],
    { encoding: 'utf8', input: '' },
  );
  assert.equal(run.status, 1, run.stdout + run.stderr);
  assert.match(run.stdout, /FAIL {2}schema: cannot check/);
});
