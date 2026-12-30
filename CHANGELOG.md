# Changelog

## [Unreleased]

### Changed
- Held to the VSL conformance kit 1.5 (28 vectors). Its ordinary Receipts record a valid payload; until now they
  said both `valid` and `recovered`, which an issuer never writes, because a recovered record is not valid. The new
  vector is a Receipt that verifies for a record that is not valid. This package's behavior does not change.

## [4.6.0] - 2026-12-18

SDCStudio 4.34's key types: a run key settles on the run-time API, and a build key's charge above
its approval threshold waits for a person's approval.

### Added
- **Run keys** (`sdcstudio_run_...`): `settle` sends a run key given the REST settle path
  (`/api/v1/vsl/settle`, the default) to the same host's `/api/v1/runtime/settle` with
  `Authorization: Bearer`, since the REST API refuses a run key. The run-time answer is returned in
  the REST envelope (`receipt`, `governance` with `decision`, `settleable` and the guidance,
  `verification`, `wallet` with `charged_credits` and `balance_credits`, `next`), so callers read
  both the same way. Build keys (`sdcstudio_build_...`) and older `sdcs_...` keys stay on the REST
  endpoint; an endpoint with any other path is used as given.
- **Approvals:** `ApprovalRequired` (a `SettleError`) with `approvalUrl`, `approvalId`,
  `estimatedCostCredits` and `pending`, for a 403 `approval_required` or `approval_pending`. Its
  message says what it costs, that nothing was spent, where to approve (the page is offered only
  when it is on the endpoint's host) and to run it again with the same idempotency key and the
  approval id. `settle` takes `approvalId`, checked before any request and sent as `SDC-Approval`;
  the command takes `--approval-id`, and the MCP `settle` tool takes `approval_id` and returns
  `approval_required` as a result.
- `checkApprovalId`, `settleTarget`, `normalizeRuntimeAnswer` and the path and prefix constants are
  exported.

### Changed
- The issuer's error code is read from `code` or `error_type`; a 409 `idempotency_in_progress` is
  waited out whichever carries it.
- A run-time 422 whose `said` (or `user_text.said`) holds `allowed_transitions` is a
  `SettleRejected`, as the REST 422 is.
- An ended approval (`approval_denied`, `approval_used`, `approval_mismatch`, `approval_expired`) is a
  `SettleError` that says which and that nothing was spent. Any other 403 carries the issuer's
  `error` or `detail`, and for a run key on the REST API says a build key is needed there.
- `approval_id` is a structural field in quoted MCP results (stays in place when it is one token).

## [4.5.0] - 2026-12-09

MCP `verify_receipt` takes the same optional evidence as the command: the Receipt JSON Schema and the payload.

### Added
- MCP `verify_receipt` accepts optional `schema` (the published Receipt JSON Schema) and `payload`
  (the payload as text, hashed as its UTF-8 bytes), passed to the same procedure as the command's
  `--schema` and `--payload`. The result reports `schema_checked`, `payload_checked` and
  `governance_checked` beside `trigger_signatures_checked` and `chain_checked`. Both are
  size-limited; a schema that is not a valid JSON Schema, or is `$async`, is refused in words.
  Matches sdcreceipt.
- A test runs every conformance vector through the MCP tool and the command with the same evidence
  and requires the same failing checks from both.

### Changed
- The `verify_receipt` description says which checks need which evidence, instead of saying every
  check runs.
- A schema that cannot be compiled (including a `$ref` it cannot resolve locally) or is `$async`
  fails the schema check with a reason instead of stopping the command; nothing is fetched.
- The `schema` argument's description and the README say to take the schema from a trusted source,
  never from the Receipt's sender.

## [4.4.0] - 2026-12-07

A trigger is signed only for a Receipt that verifies against the issuer's key document. Ports
sdcreceipt's stricter inputs and quoted MCP results. No Receipt format change.

**Operator change:** the MCP server (`sdcreceipt-ts mcp`) offers `sign_trigger` only when started
with `--issuer-keys`.

### Changed

- **Conformance kit 1.4:** all 15 condition cases, five of them the refused member shapes. CI pins the
  kit to sdcreceipt `8ba557b`.

- **Signing a trigger checks the Receipt first**, against the issuer's key document: its shape and
  version, `receipt_hash`, and every issuer signature with its key's status and window. A Receipt
  that does not verify, or whose decision is `DENY`, is refused. `receipt_id` and `condition_hash`
  are read from the Receipt that verified.
  - MCP: `sdcreceipt-ts mcp --issuer-keys FILE` (repeatable; a key_id two documents claim is
    refused). `sign_trigger` is listed only when the server has both a signing key and issuer keys,
    and refuses otherwise, naming `--issuer-keys`; issuer keys are not taken per call. Started with
    `--key` and no `--issuer-keys`, the server says so on stderr. `sign_trigger` also accepts the
    issuer's response around a Receipt, as `verify_receipt` does, and refuses one whose decision
    there is `DENY`.
  - Library: `signTrigger(key, receipt, keyId, { issuerKeys })`. Omitting `issuerKeys` signs without
    the check and emits a `DeprecationWarning` (once per process); it will be required in 5.0.
    `checkIssued(receipt, issuerKeys)` and `ISSUER_CHECKS` run the check on their own.

- **Key documents:** a `verificationMethod` whose id is already held, from `keys` or an earlier
  `verificationMethod`, is refused, as a repeat inside `keys` already was.
- **ES256:** `verify` requires the stated key to be on P-256; a key on another curve in a hand-built
  key map fails with "the stated key is not an ECDSA P-256 key".
- **`settle`:** a 409 `idempotency_in_progress` is asked again at most 20 times
  (`IN_PROGRESS_ATTEMPTS`) as well as within the time bound. A `Retry-After` that is empty,
  unreadable, negative or not finite uses the default wait. Any other failure after the request may
  have been sent is a `SettleError` naming the idempotency key.
- **Settlement Condition records:** refused inside a member (and inside the leaf an adapter stands
  for): text beside its elements, an element from a namespace other than none or SDC4, a value
  element given twice, a value element other than `xdquantity-units` with elements inside it, and
  nested members beside a value or an Exceptional Value. A NUL character is refused. A declared
  encoding other than UTF-8 is refused with its own message, and a leading byte order mark is
  dropped from a string as it is from bytes. UTF-16 input, with or without a byte order mark, is
  refused.
- **MCP results:** text from the arguments or the issuer is quoted under `user_text` (cut to 500
  characters, cut fields under `truncated`) behind a `notice`; structural tokens and check names stay
  in place, and `receipt`, `trigger`, `projection` and `canonical` are returned whole. An echoed
  `notice`, `user_text` or `truncated` key is kept as `echoed_<key>`. A tool error is
  `Tool execution error: ` with the message as a JSON string (cut to 1000 characters), then a notice.
  The notices are sdcreceipt's, word for word.

## [4.3.0] - 2026-12-05

Ports sdcreceipt 4.6.0: settle accepts an Idempotency-Key header. No Receipt format change.
Release tags are signed from this release on.

### Added

- **Idempotency-Key on `settle`.** Settle accepts an Idempotency-Key header; a repeated request with
  the same key returns the first response. `settle` takes `idempotencyKey` and generates one per call
  when it is omitted. Every retry inside the call (a timeout, a dropped connection, a 5xx, a 409 while
  the first attempt is still running, honouring `Retry-After`) resends the same key and the same bytes.
- **`settle --idempotency-key KEY`** on the command line; a new key per run when omitted.
- **MCP `settle`:** optional `idempotency_key`; the result carries the key used.
- **`SettleError.code`:** the issuer's error code when it sent one. `checkIdempotencyKey`,
  `newIdempotencyKey` and `IDEMPOTENCY_HEADER` are exported.

## [4.2.0] - 2026-11-17

Ports sdcreceipt 4.5.0: the Settlement Condition projection. No Receipt format change.

### Added

- **`projectCondition` and `conditionHash`**: a Settlement Condition record (XML) to
  `sdc-settlement-condition/1` and the SHA-256 over RFC 8785 of it, the Receipt's `condition_hash`.
  Values are lexical; an Exceptional Value is `{ev}`, beside a value `{ev, value}`. A DOCTYPE or
  entity, a non-SDC4 root, a cluster absent or twice, and an empty term are refused. Read as
  sdcreceipt reads it (ElementTree): character data before the first child, comments and processing
  instructions dropped. A declared encoding other than UTF-8 is refused.
- **`condition RECORD --cluster CT_ID [--out FILE] [--canonical]`** on the command line; exit 2 on a
  refusal.
- **MCP `condition_hash`**, offered without configuration: no network, no key.
- **Conformance kit 1.3:** all 10 condition cases. CI pins the kit to sdcreceipt `dbf142b`.
- Dependency: `saxes` 6.0.0, a strict, namespace-aware XML parser (Node has none built in).

## [4.1.0] - 2026-11-16

Ports sdcreceipt 4.4.0: `verify` follows the chain and checks key validity windows. Check names are
the VSL conformance kit 1.2's. No Receipt format change.

### Added

- **`verifyChain`** follows `previous_hash` back to the head through the earlier Receipts the
  caller holds, running the full procedure on each. Held Receipts are found by recomputed hash,
  never the recorded one, and are never fetched. Each join checks `previous_hash` and that the
  earlier signed `timestamp` is not after the later one. A link not held, two different documents
  with one hash, more than 10,000 links, or an earlier Receipt never fully triggered fails. Names:
  `chain.link[<n> <first 8 of previous_hash>…] <check>` and `chain.head`.
- **`verify --chain DIR`** (a folder of `*.json`, or one file) on the command line. A `--chain` that
  names nothing is a usage error.
- **Key validity windows.** `KeySet` keeps each key's `not_before`/`not_after` (`window(keyId)`).
  An issuer signature outside `not_before <= timestamp < not_after` fails on that signature; a party
  key whose `not_after` is at or before the Receipt's `timestamp` fails its trigger. `retired` inside
  its window passes; `revoked` fails as before. A bound not in RFC 3339 UTC `Z` form refuses the key
  document. Always on. `parseInstant` is exported.
- **MCP `verify_receipt`** takes `chain` (an empty array is still a chain) and `party_keys` as one
  document or an array, assembled with `addDocument`; the result adds `chain_checked`.
- **`keyDocument`** writes `not_before` (now, or `options.notBefore` in the `Z` form) and
  `not_after: null`, so the party window has something to read.
- **Conformance kit 1.2:** all 27 vectors and 5 key-document cases. CI pins the kit to sdcreceipt
  4.4.0 (`5bbd204`).

### Changed

- MCP `verify_receipt` refuses a key_id given in both the issuer and a party document, as the
  command line does.
- A Receipt signed by a key outside the window its issuer published, which verified before, now
  fails.

- Before registering with the MCP registry, a release waits up to 10 minutes for npm to serve the
  new version, rather than giving up after 2.5.

## [4.0.1] - 2026-11-09

### Changed

- Releases publish to npm through trusted publishing (GitHub OIDC), with provenance; no npm token is
  stored. 4.0.0 was published by hand to create the package, so 4.0.1 is the first version with
  provenance and the first in the MCP registry.
- A release skips the npm publish for a version already on npm, so a failed release can be re-run
  and still reach the MCP registry.

## [4.0.0] - 2026-11-09

### Added

- **`verify`**: the VSL verification procedure over a Settlement Receipt, as sdcreceipt implements
  it. It covers `receipt_hash` over RFC 8785 content, issuer signatures (`ES256`, and `ML-DSA-65`
  for Receipt 1.1), party triggers over `{condition_hash, receipt_id}`, trigger uniqueness,
  settlement completeness, the governance binding and the payload hash. Every check is reported,
  and the check names are sdcreceipt's.
- **Conforms to the VSL conformance kit 1.1:** all 17 vectors, each invalid one failing on the
  check the manifest names, and all 5 key-document cases. Also passes sdcgovernance's 21 RFC 8785
  vectors. CI pins the kit to sdcreceipt commit `50590c0`.
- **Key documents:**
  - `loadKeySet` reads the issuer key-set shape and did:web DID documents, admitting P-256 and
    ML-DSA-65 keys only and keeping `revoked`.
  - `assembleKeys` takes documents in caller-given roles. It refuses a key_id two documents claim,
    one listed twice, and one key in both roles.
- **The party side:** `generateKey`, `keyDocument`, `publicationPath` and `signTrigger`, with keys as
  PKCS#8 and SPKI PEM. Checked both ways against sdcreceipt 4.3.4: each verifies the other's
  triggers.
- **Strict JSON reading** (`strictParse`): it refuses duplicate object keys, integers beyond
  2^53 - 1 and excessive nesting. Canonicalization refuses values with no JSON form.
- **A command and an MCP server:**
  - `npx sdcreceipt-ts verify` takes key documents in roles.
  - `npx sdcreceipt-ts mcp` serves `verify_receipt`, `sign_trigger` when started with `--key`
    and `--key-id`, and `settle` when started with `--endpoint`. No tool takes a URL. Registered as
    `io.github.SemanticDataCharter/sdcreceipt-ts`.
- **`settle`**: asks a VSL issuer to issue a Receipt, as sdcreceipt's client does. It refuses an
  endpoint that is not `https://` (or loopback `http://`), refuses to follow a redirect, and
  requires two distinct parties before any round trip. A refused transition raises
  `SettleRejected` with the states that would have worked. `splitResponse` takes the Receipt out of
  the issuer's envelope.
  - The `settle` command takes the token only from `SDCRECEIPT_TOKEN`, never a flag.
  - The MCP `settle` tool is offered only when the server is started with `--endpoint`, and posts
    only there.
  - Tested against a stand-in issuer on loopback, not against a live one.
- **Decision tables and governance Receipts**, the parts of sdcgovernance a Receipt relies on:
  - `parseDecisionTable`, `decisionTableHash` (a governance Receipt's `table_hash`),
    `evaluateDecisionTable` (FIRST, UNIQUE, COLLECT) and an in-memory `TableRegistry` that loads
    sdcgovernance's saved records.
  - `verifyGovernanceReceipt` recomputes a governance Receipt's own `receipt_hash`, including one
    hashed before RFC 8785. It refuses, rather than guesses, a legacy Receipt carrying a number.
  - Python's semantics are kept where JavaScript differs.
  - Conforms to sdcgovernance's decision-table and governance-Receipt vectors: every table hash,
    37 evaluations, 9 governance Receipts. CI pins them to sdcgovernance commit `396c2bf`.
- **Runs in Node, Deno and browsers.** Checked 2026-11-01 on Node 24.4 (CI runs Node 20, 22 and
  24), Deno 2.5.6 (all 17 kit vectors) and Chromium 152 (the 1.1 vector with its schema).
