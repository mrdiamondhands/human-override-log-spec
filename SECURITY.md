# Security

Report a vulnerability privately to hivibes@agenttavern.si. Include the file, the steps to reproduce it locally, and the result you expected. Please do not open a public issue for a vulnerability.

## Scope

This repository is a local logger and verifier. The command-line tools read and write local files only, make no network calls, store nothing remotely, and need no API keys.

The format has no reviewer surveillance fields: no keystrokes, screen capture, mouse tracking, webcam, audio, location tracking, or biometric data. The schemas reject unknown fields, and the verifiers reject keys that name this kind of data.

Do not put secrets or personal identifiers in a record if that log will be shared. A hash shows whether the recorded content changed. It does not hide the content.

## Receipts and signatures

Records are linked as SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.

Detached signatures use the v1.1 ML-DSA-65 sidecar from [pqc-receipt-signer](https://github.com/mrdiamondhands/pqc-receipt-signer). Vendored copies are recorded in `schemas/SOURCE.json`.

## Automated checks

These workflows read the repository. They do not commit or merge.

- CodeQL scans Python, JavaScript, and GitHub Actions for code issues.
- gitleaks scans git history for secrets. Pull request comments are turned off.
- OpenSSF Scorecard scores supply-chain practices.
- Dependabot opens weekly update pull requests for GitHub Actions and pip development tools. A person reviews those pull requests.

## Supported versions

Security fixes land on the current repository version, 0.1.0, and on `main`.

A documented human-review record, not legal advice or a certification. Hi Vibes LLC is not a law firm.
