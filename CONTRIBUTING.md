# Contributing

Thank you for helping with this specification.

1. Keep the override log format stable. A change to canonical JSON, field names, or hash inputs needs a new `schema_version` and new vectors.
2. Keep the canonical JSON and chain rules aligned with receipt format v1 in sha256-compliance-receipts.
3. Keep Python and Node.js byte-for-byte aligned. Run the checks before opening a change:

```bash
python3 -m unittest discover -s tests -v
node --test tests/*.mjs
python3 tests/parity.py
```

4. Use the standard library and `node:crypto` only. Do not add package dependencies.
5. Keep the privacy floor: no reviewer surveillance fields, and `additionalProperties: false` on every schema object.
6. Describe the records as linked SHA-256 hash-chained tamper-evident receipts, and keep the note that they are not a SEC Rule 17a-4 compliant recordkeeping archive.
7. Keep the scope line: A documented human-review record, not legal advice or a certification.

By contributing, you agree that your contribution is licensed under the MIT License.
