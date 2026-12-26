#!/usr/bin/env python3
"""Byte-for-byte parity check between the Python and Node implementations.

Builds logs with both CLIs, compares the written files byte for byte, compares
canonical JSON and record hashes, compares verify output and exit codes for every
vector, and compares receipt exports. Standard library only.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = [sys.executable, str(ROOT / "python" / "override_log.py")]
NODE = ["node", str(ROOT / "typescript" / "override-log.mjs")]

STEPS = [
    ["log", "--tenant", "tenant-a", "--decision-point", "intake.classify", "--owner", "agent", "--agent-id", "agent-intake-1",
     "--proposed-action", "classify request as standard", "--human-action", "approve", "--reviewer-role", "human reviewer",
     "--timestamp", "2026-12-26T17:00:00Z"],
    ["append", "--decision-point", "intake.release", "--owner", "shared", "--agent-id", "agent-intake-1",
     "--proposed-action", "release the review summary", "--human-action", "override",
     "--override-reason", "résumé attachment is missing — café copy differs 😀", "--reviewer-role", "human reviewer",
     "--timestamp", "2026-12-26T17:05:00Z"],
    ["append", "--decision-point", "intake.release", "--owner", "shared", "--agent-id", "agent-intake-1",
     "--proposed-action", "release the review summary", "--human-action", "escalate", "--escalation-to", "review lead",
     "--appeal-status", "requested", "--reviewer-role", "human reviewer", "--timestamp", "2026-12-26T17:10:00Z"],
    ["append", "--decision-point", "intake.exception", "--owner", "human", "--proposed-action", "close the exception",
     "--human-action", "halt", "--override-reason", "exception needs a second look", "--reviewer-role", "senior reviewer",
     "--timestamp", "2026-12-26T17:15:00Z"],
]

CANONICAL_SAMPLES = [
    {"b": 1, "a": "é 😀"},
    {"\U0001F600": "x", "\uFF21": "y", "A": [True, None, 2.0]},
    {"nested": {"z": {"k": "v"}, "a": []}, "quote": "say \"hi\" \\ done", "ctrl": "tab\there"},
]


def run(cmd, cwd=None):
    return subprocess.run(cmd, cwd=cwd or ROOT, capture_output=True)


def main() -> int:
    checks = 0
    failures = []

    def check(name, ok, detail=""):
        nonlocal checks
        checks += 1
        print(("OK   " if ok else "FAIL ") + name + ((" — " + detail) if detail and not ok else ""))
        if not ok:
            failures.append(name)

    with tempfile.TemporaryDirectory() as tmp:
        logs = {}
        for label, tool in (("python", PY), ("node", NODE)):
            out = Path(tmp) / (label + ".json")
            for i, step in enumerate(STEPS):
                args = list(step)
                if i == 0:
                    args += ["--out", str(out)]
                else:
                    args += ["--log", str(out)]
                r = run(tool + args)
                if r.returncode != 0:
                    check(f"{label} build step {i}", False, r.stderr.decode())
            logs[label] = out
        check("log files are byte-for-byte identical", logs["python"].read_bytes() == logs["node"].read_bytes())

        log = json.loads(logs["python"].read_text(encoding="utf-8"))
        for i, rec in enumerate(log["records"]):
            sample = Path(tmp) / f"record-{i}.json"
            sample.write_text(json.dumps(rec, ensure_ascii=False), encoding="utf-8")
            a = run(PY + ["canonical", str(sample)]).stdout
            b = run(NODE + ["canonical", str(sample)]).stdout
            check(f"canonical JSON identical for record {i}", a == b and len(a) > 0)

        for i, sample_obj in enumerate(CANONICAL_SAMPLES):
            sample = Path(tmp) / f"sample-{i}.json"
            sample.write_text(json.dumps(sample_obj, ensure_ascii=False), encoding="utf-8")
            a = run(PY + ["canonical", str(sample)]).stdout
            b = run(NODE + ["canonical", str(sample)]).stdout
            check(f"canonical JSON identical for sample {i}", a == b and len(a) > 0)

        for label, path in (("python-built", logs["python"]), ("node-built", logs["node"])):
            a = run(PY + ["verify", str(path), "--json"])
            b = run(NODE + ["verify", str(path), "--json"])
            check(f"verify --json identical for {label} log", a.stdout == b.stdout and a.returncode == b.returncode == 0)

        for vector in sorted((ROOT / "vectors").glob("*.json")):
            a = run(PY + ["verify", str(vector)])
            b = run(NODE + ["verify", str(vector)])
            check(f"verify output and exit code identical for vectors/{vector.name}",
                  a.stdout == b.stdout and a.returncode == b.returncode)

        exports = {}
        for label, tool in (("python", PY), ("node", NODE)):
            out = Path(tmp) / (label + "-receipts.json")
            r = run(tool + ["export-receipts", "--log", str(ROOT / "vectors" / "valid-chain.json"), "--out", str(out)])
            check(f"{label} export-receipts exits 0", r.returncode == 0, r.stderr.decode())
            exports[label] = out
        check("receipt exports are byte-for-byte identical",
              exports["python"].read_bytes() == exports["node"].read_bytes())

        a = run(PY + ["validate-map", str(ROOT / "examples" / "decision-map-example.json")])
        b = run(NODE + ["validate-map", str(ROOT / "examples" / "decision-map-example.json")])
        check("validate-map output identical", a.stdout == b.stdout and a.returncode == b.returncode == 0)

    if failures:
        print(f"parity: {checks - len(failures)}/{checks} checks passed")
        return 1
    print(f"parity: {checks}/{checks} checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
