/**
 * The Settlement Condition projection, held to the VSL conformance kit 1.3 condition cases (the
 * kit is sdcreceipt's `tests/conformance/`: a sibling sdcreceipt checkout, or SDCRECEIPT_KIT), as
 * sdcreceipt's own `tests/test_conformance.py` holds `sdcreceipt condition` to them.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { canonicalizeBytes, ConditionError, conditionHash, parseConditionRecord, projectCondition, strictParse } from '../src/index.js';
import { handle } from '../src/mcp.js';

const here = dirname(fileURLToPath(import.meta.url));
const KIT = resolve(process.env.SDCRECEIPT_KIT ?? join(here, '..', '..', 'sdcreceipt', 'tests', 'conformance'));
const read = (f: string) => readFileSync(join(KIT, f), 'utf8');
const manifest = strictParse(read('manifest.json')) as any;
const cases: any[] = manifest.conditions ?? [];

test('the kit carries the condition cases (1.3, 1.4)', () => {
  assert.equal(manifest.version, '1.4');
  assert.equal(cases.length, 15);
});

for (const c of cases) {
  test(`condition case ${c.name} (${c.expect})`, () => {
    const record = new Uint8Array(readFileSync(join(KIT, c.file)));
    if (c.expect === 'refused') {
      assert.throws(() => projectCondition(record, c.cluster), ConditionError);
      return;
    }
    assert.deepEqual(projectCondition(record, c.cluster), strictParse(read(c.projection)));
    assert.equal(conditionHash(record, c.cluster)[0], c.condition_hash);
  });
}

test('the same/differs relations hold', () => {
  const by = Object.fromEntries(cases.map((c) => [c.name, c.condition_hash]));
  for (const c of cases) {
    if (c.same_as) assert.equal(by[c.name], by[c.same_as], c.name);
    if (c.differs_from) assert.notEqual(by[c.name], by[c.differs_from], c.name);
  }
});

const base = read('conditions/settlement-condition-ledger-account.xml');
const CLUSTER = 'eid1kx2nx04u3okbo18vqrks';
const ESCROW = 'j2bn2htdkisk9lluiehmihfv';
const TARGET = 'gel80vtu8pcs59cl7liqfemz';

test('a string and its UTF-8 bytes project alike; the canonical bytes are RFC 8785 of the projection', () => {
  const [a, canon] = conditionHash(base, CLUSTER);
  assert.equal(conditionHash(new TextEncoder().encode(base), CLUSTER)[0], a);
  assert.deepEqual(canon, canonicalizeBytes(projectCondition(base, CLUSTER)));
});

test('character references, CDATA and comments read as ElementTree reads them', () => {
  const swap = (v: string) => base.replace('<xdstring-value>42</xdstring-value>', `<xdstring-value>${v}</xdstring-value>`);
  const value = (xml: string) => (projectCondition(xml, CLUSTER).terms[TARGET] as any)[ESCROW];
  assert.equal(value(swap('&#52;2')), '42');
  assert.equal(value(swap('<![CDATA[4]]>2')), '42');
  assert.equal(value(swap('4<!-- c -->2')), '42');
  assert.equal(value(swap('4<?pi x?>2')), '42');
  assert.equal(value(swap('A &amp; B')), 'A & B');
  assert.equal(value(swap(' 42 ')), ' 42 ', 'values are lexical: no trimming');
});

test('malformed or undeclared-entity records are refused', () => {
  for (const bad of [base.replace('</sdc4:dm-', '</sdc4:dmx-'), base.replace('>42<', '>&nbsp;42<'), base.replace('xmlns:sdc4=', 'xmlns:other=')]) {
    assert.throws(() => projectCondition(bad, CLUSTER), ConditionError);
  }
  assert.throws(() => projectCondition(base.replace("encoding='UTF-8'", "encoding='ISO-8859-1'"), CLUSTER), ConditionError);
  assert.throws(() => projectCondition(new Uint8Array([0x3c, 0xff, 0xfe]), CLUSTER), ConditionError);
});

const ESCROW_VALUE = '<xdstring-value>42</xdstring-value>';
const ADAPTER = '<sdc4:ms-agj9te9txytrohoedwnfq9bx>';
const TARGET_LABEL = '<label>Settlement Target</label>';
const Z = 'z'.repeat(24);

/** Records the schema does not allow, which a projection would otherwise resolve one way or another. */
const refusedInsideAMember: [string, string][] = [
  ['a value element from another namespace', base.replace(ESCROW_VALUE, '<x:xdstring-value xmlns:x="urn:example:other">42</x:xdstring-value>')],
  ['an element from another namespace beside the value', base.replace(ESCROW_VALUE, `${ESCROW_VALUE}<x:note xmlns:x="urn:example:other">n</x:note>`)],
  ['a value element twice', base.replace(ESCROW_VALUE, '<xdstring-value>a</xdstring-value><xdstring-value>b</xdstring-value>')],
  ['a temporal value twice', base.replace('<xdtemporal-datetime>2026-12-31T23:59:59Z</xdtemporal-datetime>', '<xdtemporal-datetime>2026-12-31T23:59:59Z</xdtemporal-datetime><xdtemporal-datetime>2027-01-01T00:00:00Z</xdtemporal-datetime>')],
  ['quantity units twice', base.replace('</xdquantity-units>', '</xdquantity-units><xdquantity-units><xdstring-value>EUR</xdstring-value></xdquantity-units>')],
  ['a value beside a nested member', base.replace(ESCROW_VALUE, `<xdstring-value>a</xdstring-value><sdc4:ms-${Z}><label>z</label><xdstring-value>b</xdstring-value></sdc4:ms-${Z}>`)],
  ['a value beside a cluster\'s members', base.replace(TARGET_LABEL, `${TARGET_LABEL}<xdstring-value>x</xdstring-value>`)],
  ['an Exceptional Value beside a cluster\'s members', base.replace(TARGET_LABEL, `${TARGET_LABEL}<sdc4:ASKU><ev-name>Asked but Unknown</ev-name></sdc4:ASKU>`)],
  ['text before the elements of a leaf', base.replace(ESCROW_VALUE, `stray${ESCROW_VALUE}`)],
  ['text after an element of a leaf', base.replace(ESCROW_VALUE, `${ESCROW_VALUE}stray`)],
  ['text inside an adapter', base.replace(ADAPTER, `${ADAPTER}stray`)],
  ['text beside a cluster\'s members', base.replace(TARGET_LABEL, `${TARGET_LABEL}stray`)],
  ['CDATA text beside the elements', base.replace(ESCROW_VALUE, `${ESCROW_VALUE}<![CDATA[x]]>`)],
  ['an element inside a value', base.replace(ESCROW_VALUE, '<xdstring-value>a<b/>c</xdstring-value>')],
  ['an element inside a quantity value', base.replace('<xdquantity-value>1250.00</xdquantity-value>', '<xdquantity-value>1250.00<b/></xdquantity-value>')],
];

for (const [why, xml] of refusedInsideAMember) {
  test(`refused inside a member: ${why}`, () => {
    assert.throws(() => projectCondition(xml, CLUSTER), ConditionError);
  });
}

test('whitespace beside the elements, comments and processing instructions are not text', () => {
  const ok = projectCondition(base, CLUSTER);
  for (const spaced of [
    base.replace(ESCROW_VALUE, `\n\t ${ESCROW_VALUE} 　\n`),
    base.replace(ESCROW_VALUE, `<!-- c -->${ESCROW_VALUE}<?pi x?>`),
  ]) {
    assert.deepEqual(projectCondition(spaced, CLUSTER), ok);
  }
  // Python's str.strip() does not take U+FEFF as whitespace, so neither does this.
  assert.throws(() => projectCondition(base.replace(ESCROW_VALUE, `${ESCROW_VALUE}﻿`), CLUSTER), ConditionError);
});

test('quantity units keep their own elements', () => {
  assert.deepEqual((projectCondition(base, CLUSTER).terms as any).j7gqxvhmv9gj8vm1waato9b3, { value: '1250.00', units: 'USD' });
});

/** A record whose escrow value is an internal entity, declared in a DOCTYPE. */
const withEntity = () => `<?xml version="1.0"?><!DOCTYPE dm [<!ENTITY e "expanded">]>${base.replace('>42<', '>&e;<').split('?>').slice(1).join('?>')}`;

/** UTF-16 bytes, with or without a byte order mark; little- or big-endian. */
function utf16(text: string, { bom, bigEndian }: { bom: boolean; bigEndian: boolean }): Uint8Array {
  const units = Array.from({ length: text.length }, (_, i) => text.charCodeAt(i));
  if (bom) units.unshift(0xfeff);
  const out = new Uint8Array(units.length * 2);
  units.forEach((u, i) => {
    out[2 * i + (bigEndian ? 0 : 1)] = u >> 8;
    out[2 * i + (bigEndian ? 1 : 0)] = u & 0xff;
  });
  return out;
}

for (const bom of [true, false]) {
  for (const bigEndian of [false, true]) {
    test(`a declaration in UTF-16 (${bigEndian ? 'BE' : 'LE'}, ${bom ? 'with' : 'without'} a byte order mark) is refused rather than read`, () => {
      assert.throws(() => projectCondition(utf16(withEntity(), { bom, bigEndian }), CLUSTER), ConditionError);
      // Without the declaration too: only UTF-8 is read.
      assert.throws(() => projectCondition(utf16(base, { bom, bigEndian }), CLUSTER), ConditionError);
    });
  }
}

test('a declaration is refused in UTF-8, as a string and as bytes', () => {
  assert.throws(() => projectCondition(withEntity(), CLUSTER), /DOCTYPE or entity/);
  assert.throws(() => projectCondition(new TextEncoder().encode(withEntity()), CLUSTER), /DOCTYPE or entity/);
  assert.throws(() => parseConditionRecord('<!DOCTYPE dm><dm/>'), /DOCTYPE or entity/);
});

test('a NUL is refused, and so is another declared encoding', () => {
  assert.throws(() => projectCondition(base.replace('>42<', '>4\u00002<'), CLUSTER), /NUL/);
  assert.throws(() => projectCondition(base.replace("encoding='UTF-8'", "encoding='UTF-16'"), CLUSTER), /encoding/);
  assert.throws(() => projectCondition(base.replace("encoding='UTF-8'", "encoding=''"), CLUSTER), /encoding/);
  assert.deepEqual(projectCondition(base.replace("encoding='UTF-8'", "encoding='utf8'"), CLUSTER), projectCondition(base, CLUSTER));
});

test('UTF-8 with a byte order mark is read, as bytes and as a string', () => {
  const ok = projectCondition(base, CLUSTER);
  assert.deepEqual(projectCondition(new Uint8Array([0xef, 0xbb, 0xbf, ...new TextEncoder().encode(base)]), CLUSTER), ok);
  assert.deepEqual(projectCondition('﻿' + base, CLUSTER), ok);
});

const cli = (...args: string[]) =>
  spawnSync(process.execPath, ['--import', 'tsx', join(here, '..', 'src', 'cli.ts'), ...args], { encoding: 'utf8', input: '' });

test('the condition command prints the hash, writes the projection, and exits 2 on a refusal', () => {
  const c = cases[0];
  const out = join(mkdtempSync(join(tmpdir(), 'cond-')), 'projection.json');
  const ok = cli('condition', join(KIT, c.file), '--cluster', c.cluster, '--out', out);
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(ok.stdout.trim(), c.condition_hash);
  assert.deepEqual(strictParse(readFileSync(out, 'utf8')), strictParse(read(c.projection)));
  const refused = cli('condition', join(KIT, c.file), '--cluster', 'z'.repeat(24));
  assert.equal(refused.status, 2);
  assert.equal(refused.stdout, '');
});

test('the MCP tool is offered without configuration and returns the same hash', async () => {
  const list = (await handle({ jsonrpc: '2.0', id: 1, method: 'tools/list' })) as any;
  assert.ok(list.result.tools.some((t: any) => t.name === 'condition_hash'));
  const c = cases[0];
  const call = async (args: object) => ((await handle({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'condition_hash', arguments: args } })) as any).result;
  const r = await call({ record: read(c.file), cluster: c.cluster });
  assert.equal(JSON.parse(r.content[0].text).condition_hash, c.condition_hash);
  assert.equal((await call({ record: read(c.file), cluster: 'z'.repeat(24) })).isError, true);
  assert.equal((await call({ record: 1, cluster: c.cluster })).isError, true);
});
