# Contributing

Thank you for helping with human-override-log-spec.

1. Open a pull request against `main`. Do not push to `main` directly.
2. Keep the override log format stable. A change to canonical JSON, field names, or hash inputs needs a new `schema_version` and new vectors.
3. Keep the canonical JSON and chain rules aligned with receipt format v1 in sha256-compliance-receipts.
4. Keep Python and Node.js byte-for-byte aligned. Use the standard library and `node:crypto` only. Do not add package dependencies to the logger or verifier.
5. Keep the privacy floor: no reviewer surveillance fields, and `additionalProperties: false` on every schema object.
6. If you change a vendored sidecar schema or spec, copy the canonical file and update `schemas/SOURCE.json`. CI fails if a copy drifts.
7. Keep receipt wording stable: SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.
8. Run the same checks CI runs:

```bash
python3 -m pip install ruff jsonschema
python3 -m ruff check python tests scripts
python3 -m unittest discover -s tests -v
node --test tests/*.mjs
python3 tests/parity.py
python3 tests/validate_schemas.py
python3 python/override_log.py verify-vectors
node typescript/override-log.mjs verify-vectors
python3 scripts/check_wording.py
python3 scripts/check_readme_standard.py --no-hosted-table
python3 scripts/check_schema_drift.py
python3 scripts/prove_repo_checks.py
```

9. Fill in the pull request template. The Proof section is required: screenshots or real command output, plus the commit SHA.

Public copy must keep the "Not legal advice" line and follow the Hi Vibes wording rules. Keep the scope line: A documented human-review record, not legal advice or a certification.

By contributing, you agree that your contribution is licensed under the MIT License.
