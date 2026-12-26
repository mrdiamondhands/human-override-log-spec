# Changelog

## v0.1.0 — 2026-12-26

Initial release.

- Override log format v1 for human-versus-agent decision ownership and override audit trails.
- JSON Schema 2020-12 files for override records, override logs, and decision maps.
- Python 3.10+ CLI (standard library only) and Node.js 18+ CLI (`node:crypto` only) with log, append, verify, validate-map, export-receipts, canonical, and verify-vectors.
- Same canonical JSON and hash-chain conventions as sha256-compliance-receipts, with a receipt export that verifies with that project.
- Privacy floor: no reviewer surveillance fields.
- Golden and tamper vectors, plus a byte-for-byte Python and Node parity check.
- Records are linked as SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.
- A documented human-review record, not legal advice or a certification.
