# Security

Report a vulnerability to hivibes@agenttavern.si. Include the file, the steps to reproduce it locally, and the result you expected.

## Privacy floor

The command-line tools read and write local files only and make no network calls.

The format has no reviewer surveillance fields: no keystrokes, screen capture, mouse tracking, webcam, audio, location tracking, or biometric data. The schemas reject unknown fields, and the verifiers reject keys that name this kind of data.

Do not put secrets or personal identifiers in a record if that log will be shared. A hash shows whether the recorded content changed. It does not hide the content.

Records are linked as SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.

A documented human-review record, not legal advice or a certification.
