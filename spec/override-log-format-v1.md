# Override log format v1

This document defines the human override log format, schema version `1.0`: records of who owns each decision (`human`, `agent`, or `shared`) and what a person did with a proposed action (`approve`, `override`, `halt`, or `escalate`).

Records are linked as SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.

A documented human-review record, not legal advice or a certification. Hi Vibes LLC is not a law firm, customs broker, lender, or insurer.

## Relationship to receipt format v1

This format reuses the canonical JSON and hash-chain conventions of receipt format v1 from [sha256-compliance-receipts](https://github.com/mrdiamondhands/sha256-compliance-receipts):

- The same canonical JSON rules (below).
- The same genesis `prev_hash`: `"0"` repeated 64 times.
- Each record's `prev_hash` is the previous record's `record_hash` in the same chain, the same way a receipt's `prev_hash` is the previous receipt's `receipt_hash`.
- The record hash is the SHA-256 hex digest of the canonical JSON of the record with its own hash field omitted.
- Optional per-tenant chains with the same `tenant_id` rules.

The hash field is named `record_hash` here and `receipt_hash` in receipt format v1. To check an override log with the receipt tools, run `export-receipts`, which wraps each override record as the `payload` of a receipt-format-v1 receipt (`event_type` `"human_override"`, `recorded_at` equal to the record `timestamp`, `sequence` equal to the record's position). The exported chain verifies with `cli/receipts.py`, `cli/receipts.mjs`, and `browser/verify.html` from that project.

## Canonical JSON

Hashes are computed over canonical JSON with these rules:

1. Encode the canonical text as UTF-8.
2. Sort object keys by Unicode code point, not by UTF-16 code unit.
3. Use compact separators: `,` between items and `:` between a key and its value. No extra whitespace.
4. Keep non-ASCII characters as UTF-8. Do not escape them as `\uXXXX`.
5. Escape only the characters JSON requires: quotation mark, reverse solidus, and control characters U+0000 through U+001F.
6. Numbers must be integers in the inclusive range `-9007199254740991` to `9007199254740991`. Non-integer numbers are rejected so Python and Node.js serialize the same bytes. An integral value written as `2.0` is treated as the integer `2`.
7. `true`, `false`, and `null` use their JSON spellings.

Python reference: `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` after integral floats are normalized to integers.

## Record object

| Field | Rule |
|---|---|
| `schema_version` | `"1.0"` |
| `record_id` | Stable identifier, 1 to 80 characters of letters, digits, dot, underscore, colon, or hyphen. If the caller does not supply one, it is `ovr_` plus the first 24 hex characters of SHA-256 over the canonical JSON of `{decision_point, human_action, prev_hash, proposed_action, tenant_id, timestamp}`, where `tenant_id` is `null` when the record is not tenant-scoped. |
| `timestamp` | UTC timestamp `YYYY-MM-DDTHH:MM:SSZ` of the human action. |
| `decision_point` | Identifier of the decision point, 1 to 120 characters, same character set as `record_id`. |
| `owner` | `"human"`, `"agent"`, or `"shared"`. |
| `agent_id` | Agent that proposed the action, or `null`. Must be non-null when `owner` is `agent` or `shared`. |
| `proposed_action` | String of 1 to 2000 characters. |
| `human_action` | `"approve"`, `"override"`, `"halt"`, or `"escalate"`. |
| `override_reason` | String of 1 to 2000 characters, or `null`. Must be non-null when `human_action` is `override` or `halt`. |
| `reviewer_role` | Role of the person who acted, 1 to 120 characters. A role label, not a personal identifier. |
| `escalation_to` | Role or desk the decision was escalated to, or `null`. Must be non-null when `human_action` is `escalate`. |
| `appeal_status` | `"none"`, `"requested"`, `"under_review"`, `"upheld"`, `"overturned"`, or `"withdrawn"`. |
| `prev_hash` | For the first record, the genesis value. Otherwise the `record_hash` of the previous record in the same chain. |
| `record_hash` | SHA-256 hex digest of the canonical JSON of the record with `record_hash` omitted. |
| `tenant_id` | Optional. Tenant that owns this chain. Letters, digits, dot, underscore, and hyphen. 1 to 64 characters. |

Every field above except `tenant_id` is required. Nullable fields are present with the value `null` when they do not apply. No other fields are allowed.

`record_id` values must be unique within a log.

## Log object

| Field | Rule |
|---|---|
| `schema_version` | `"1.0"` |
| `tenant_id` | Optional. When present, every record must carry the same `tenant_id`. |
| `record_count` | Number of records. |
| `head_hash` | `record_hash` of the last record, or the genesis value if the log is empty. |
| `records` | Array of record objects, in chain order. |

No other top-level fields are allowed.

## Per-tenant chain isolation

A log is either tenant-scoped or not. If the log object has `tenant_id`, or the input is an array or single record whose first record has `tenant_id`, the log is tenant-scoped and every record must carry that same `tenant_id`. A record from another tenant must not be spliced into the chain, even if that record's own hash recomputes and its `prev_hash` points at the preceding record. In a log that is not tenant-scoped, no record may carry `tenant_id`.

## Decision map

A decision map lists decision points and who owns each one.

| Field | Rule |
|---|---|
| `schema_version` | `"1.0"` |
| `map_id` | Identifier, 1 to 120 characters. |
| `title` | Optional string, 1 to 200 characters. |
| `tenant_id` | Optional tenant identifier. |
| `decision_points` | Non-empty array of decision point objects. |

Each decision point object has `decision_point` and `owner` (`human`, `agent`, or `shared`), and optionally `description`, `agent_id`, `escalation_to`, and `reviewer_role`. `decision_point` values must be unique. `agent_id` is required when `owner` is `agent` or `shared`. `escalation_to` is required when `owner` is `human` or `shared`, so every decision a person owns or shares names a role or desk to escalate to.

When a decision map is supplied to `verify`, each record's `decision_point` must be in the map and its `owner` must equal the map's owner for that decision point.

## Privacy floor

The log records decisions, not the people who review them.

- No field records keystrokes, typing speed, screen capture, mouse or cursor tracking, clicks, webcam or video, audio, location tracking, or biometric data such as fingerprints, face, iris, voice, gaze, or heart rate.
- The schemas set `additionalProperties: false` on records, logs, and decision point objects, so any field not listed in this document is rejected.
- Both verifiers also reject any key, at any depth, whose name contains a surveillance term such as `keystroke`, `screen`, `mouse`, `webcam`, `biometric`, or `gaze`, and name it in the error.
- The logger refuses to write a record that includes an unknown field.
- `reviewer_role` holds a role label. Do not put a person's name, email, or other identifier in it.

## Verification algorithm

1. Read a log object, one record object, or an array of records.
2. If the input is a log object, check `schema_version`, reject unknown log fields, check that `record_count` equals the number of records, and check that `head_hash` equals the last `record_hash`.
3. Determine whether the log is tenant-scoped.
4. For each record at index `i`:
   - Require every v1 field and reject unknown fields and surveillance keys.
   - Check each field against the rules in the record table, including the conditional rules for `override_reason`, `escalation_to`, `agent_id`, and `reviewer_role`.
   - Check tenant scope as described above.
   - If `i` is `0`, require `prev_hash` to be the genesis value. Otherwise require `prev_hash` to equal the previous record's stored `record_hash`.
   - Recompute `record_hash` from the record with `record_hash` omitted.
   - Require `record_id` to be unique in the log.
   - If a decision map was supplied, check `decision_point` and `owner` against it.
5. A single record that is not the first in its chain cannot prove its link by itself. Verification of that lone record fails until the full log is supplied.
6. If `--expect-head` or `--expect-count` is supplied, compare it with the computed head hash or record count.
7. The result is `PASS` only when no check fails. Otherwise the result is `FAIL`, with diagnostics for edited fields, missing records, reordered records, cross-tenant splices, schema errors, and forbidden surveillance fields.

Exit code `0` means pass. Exit code `1` means verification failed. Exit code `2` means the input could not be read.

## Limits

A hash chain shows later edits, deletions, insertions, and reordering when the checked file is compared with its recorded hashes and links. Removing the newest records, or rewriting an entire log and recomputing every hash, can be detected only against a head hash or record count kept somewhere else. Use `--expect-head` and `--expect-count` for that comparison.

The format records what was entered about a decision. It does not decide whether the decision was right.
