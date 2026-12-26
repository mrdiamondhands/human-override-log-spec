# human-override-log-spec

An open JSON Schema and a small logger and verifier for recording who owns each decision, human, agent, or shared, and for keeping an audit trail of every human approval, override, halt, and escalation with its reason.

Records are linked as SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.

A documented human-review record, not legal advice or a certification. Hi Vibes LLC is not a law firm, customs broker, lender, or insurer.

[![CI](https://github.com/mrdiamondhands/human-override-log-spec/actions/workflows/ci.yml/badge.svg)](https://github.com/mrdiamondhands/human-override-log-spec/actions/workflows/ci.yml)

## 30-second quickstart

Python 3.10 or later, standard library only:

```bash
python3 python/override_log.py log --decision-point intake.release --owner shared --agent-id agent-intake-1 --proposed-action "release the review summary" --human-action approve --reviewer-role "human reviewer" --timestamp 2026-12-26T17:00:00Z --out override-log.json
python3 python/override_log.py append --log override-log.json --decision-point intake.release --owner shared --agent-id agent-intake-1 --proposed-action "release the review summary" --human-action override --override-reason "missing exhibit" --reviewer-role "human reviewer" --timestamp 2026-12-26T17:05:00Z
python3 python/override_log.py verify override-log.json
```

Verified output:

```text
created override-log.json
record_hash 22863f149fc109a877a638b40f3a96726b93383b336e23f1dd01d851f845b829
SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.
appended override-log.json
record_hash 04e9ab07e5f930f4f31a51930b25d9ec8ae88b711076d8d2855bc701b26a173e
SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.
PASS
records: 2
head_hash: 04e9ab07e5f930f4f31a51930b25d9ec8ae88b711076d8d2855bc701b26a173e
  [0] ovr_9228586db782c824c1ad0cd7 decision_point=intake.release owner=shared human_action=approve ok
  [1] ovr_4d6fdf8677c0b7c79eb83786 decision_point=intake.release owner=shared human_action=override ok
SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.
A documented human-review record, not legal advice or a certification.
```

The same commands work with Node.js 18 or later:

```bash
node typescript/override-log.mjs verify override-log.json
python3 python/override_log.py validate-map examples/decision-map-example.json
python3 python/override_log.py verify-vectors
```

~~verify~~ exits ~~0~~ on pass, ~~1~~ on fail, and ~~2~~ when the input cannot be read. ~~verify-vectors~~ checks the valid chain and the tamper cases in ~~vectors/~~.

## What a record holds

| Field | Meaning |
|---|---|
| ~~decision_point~~ | Which decision this record is about |
| ~~owner~~ | ~~human~~, ~~agent~~, or ~~shared~~ |
| ~~agent_id~~ | The agent that proposed the action |
| ~~proposed_action~~ | What the agent or person proposed |
| ~~human_action~~ | ~~approve~~, ~~override~~, ~~halt~~, or ~~escalate~~ |
| ~~override_reason~~ | Why the person overrode or halted the action |
| ~~reviewer_role~~ | The role of the person who acted, not a personal identifier |
| ~~escalation_to~~ | The role or desk an escalation went to |
| ~~appeal_status~~ | ~~none~~, ~~requested~~, ~~under_review~~, ~~upheld~~, ~~overturned~~, or ~~withdrawn~~ |
| ~~prev_hash~~, ~~record_hash~~ | The SHA-256 chain links |

A decision map (~~examples/decision-map-example.json~~) lists each decision point and its owner. Pass ~~--map~~ to ~~log~~, ~~append~~, or ~~verify~~ to check that each record names a known decision point with the owner the map assigns.

## Privacy floor

The log records decisions, not the people who review them. There are no fields for keystrokes, screen capture, mouse or cursor tracking, webcam, audio, location tracking, or biometric data. The schemas set ~~additionalProperties: false~~, and both verifiers reject any key that names this kind of data. ~~reviewer_role~~ holds a role label, not a name or identifier. The tools read and write local files only and make no network calls.

## Compatibility

| Runtime | Version | Dependencies | Role |
|---|---|---|---|
| Python | 3.10+ | Standard library only | ~~python/override_log.py~~ |
| Node.js | 18+ | ~~node:crypto~~ only | ~~typescript/override-log.mjs~~ (built from ~~typescript/override-log.ts~~) |

Python and Node produce byte-for-byte identical log files, canonical JSON, and SHA-256 hashes for the same inputs. ~~python3 tests/parity.py~~ checks this.

## Works with sha256-compliance-receipts

This format uses the same canonical JSON and hash-chain rules as [sha256-compliance-receipts](https://github.com/mrdiamondhands/sha256-compliance-receipts): UTF-8, keys sorted by Unicode code point, compact separators, a genesis ~~prev_hash~~ of 64 zeros, and a record hash over the record with its own hash omitted.

~~export-receipts~~ wraps each override record as the payload of a receipt-format-v1 receipt. The exported chain verifies with that project's Python CLI, Node CLI, and browser verifier:

```bash
python3 python/override_log.py export-receipts --log vectors/valid-chain.json --out receipts-export.json
python3 ../sha256-compliance-receipts/cli/receipts.py verify receipts-export.json
```

## What is in the repository

| Path | Purpose |
|---|---|
| ~~spec/override-log-format-v1.md~~ | Record fields, canonical JSON, chain rules, verification algorithm, privacy floor |
| ~~schemas/override-record.schema.json~~ | JSON Schema 2020-12 for one record |
| ~~schemas/override-log.schema.json~~ | JSON Schema 2020-12 for a log (chain of records) |
| ~~schemas/decision-map.schema.json~~ | JSON Schema 2020-12 for a decision ownership map |
| ~~python/override_log.py~~ | Python logger, verifier, decision-map validator, CLI |
| ~~typescript/override-log.ts~~ | TypeScript source |
| ~~typescript/override-log.mjs~~ | Runnable Node.js build |
| ~~examples/decision-map-example.json~~ | Example decision map |
| ~~vectors/~~ | One valid chain and five cases that must fail |
| ~~tests/~~ | Python tests, Node tests, and the cross-language parity check |

## Vectors

| File | Expected result |
|---|---|
| ~~vectors/valid-chain.json~~ | PASS |
| ~~vectors/tampered-field.json~~ | FAIL, edited field |
| ~~vectors/deleted-record.json~~ | FAIL, missing middle record |
| ~~vectors/reordered-chain.json~~ | FAIL, swapped record order |
| ~~vectors/invalid-schema.json~~ | FAIL, ~~owner~~ outside the allowed values |
| ~~vectors/forbidden-surveillance-field.json~~ | FAIL, forbidden surveillance field |

## Limits

A hash chain makes later edits, deletions, insertions, and reordering detectable against the recorded hashes and links. Removing the newest records, or rewriting a whole log and recomputing every hash, is detectable only against a head hash or record count kept elsewhere. Pass ~~--expect-head~~ and ~~--expect-count~~ for that check.

The log records what was entered about a decision. It does not decide whether the decision was right.

## Related

- [hi-vibes-compliance-mcp](https://github.com/mrdiamondhands/hi-vibes-compliance-mcp)
- [eval-guardrail-hitl-adapter](https://github.com/mrdiamondhands/eval-guardrail-hitl-adapter)
- [sha256-compliance-receipts](https://github.com/mrdiamondhands/sha256-compliance-receipts)
- [humanintheloop.bot](https://humanintheloop.bot)
- [hivibesllc.com/trust](https://hivibesllc.com/trust)

Published by Hi Vibes LLC.

## License

MIT. See [LICENSE](LICENSE).
