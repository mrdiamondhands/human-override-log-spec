// Node tests for human-override-log-spec. Run: node --test tests/*.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, writeFileSync, existsSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import {
  canonicalJson,
  buildRecord,
  buildLog,
  verifyDocument,
  validateDecisionMap,
  toReceiptChain,
  recordDigest,
  GENESIS_PREV_HASH,
  VECTOR_EXPECTATIONS,
} from "../typescript/override-log.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const nodeCli = join(root, "typescript", "override-log.mjs");
const pyCli = join(root, "python", "override_log.py");
const seed2 = join(root, "..", "sha256-compliance-receipts");

const load = (p) => JSON.parse(readFileSync(p, "utf8"));
const run = (cmd, args) => spawnSync(cmd, args, { cwd: root, encoding: "utf8" });

const BASE = {
  decision_point: "intake.release",
  owner: "shared",
  agent_id: "agent-intake-1",
  proposed_action: "release the review summary",
  human_action: "approve",
  reviewer_role: "human reviewer",
  timestamp: "2026-12-26T17:00:00Z",
};

function makeLog(list, tenant = null) {
  const records = [];
  let prev = GENESIS_PREV_HASH;
  for (const f of list) {
    const fields = { ...f };
    if (tenant) fields.tenant_id = tenant;
    const r = buildRecord(fields, prev);
    records.push(r);
    prev = r.record_hash;
  }
  return buildLog(records, tenant);
}

test("canonical JSON rules", () => {
  assert.equal(canonicalJson({ b: 1, a: "é 😀" }), '{"a":"é 😀","b":1}');
  assert.equal(canonicalJson({ "\u{1F600}": 1, "\uFF21": 2 }), '{"\uFF21":2,"\u{1F600}":1}');
  assert.equal(canonicalJson({ x: -0 }), '{"x":0}');
  assert.throws(() => canonicalJson({ x: 1.5 }));
});

test("build and verify a log", () => {
  const log = makeLog([BASE, { ...BASE, human_action: "override", override_reason: "missing exhibit" }]);
  const report = verifyDocument(log);
  assert.equal(report.ok, true, report.errors.join("; "));
  assert.equal(log.records[0].prev_hash, "0".repeat(64));
  assert.equal(log.records[1].prev_hash, log.records[0].record_hash);
});

test("conditional field rules", () => {
  assert.throws(() => buildRecord({ ...BASE, human_action: "override" }, GENESIS_PREV_HASH));
  assert.throws(() => buildRecord({ ...BASE, human_action: "halt" }, GENESIS_PREV_HASH));
  assert.throws(() => buildRecord({ ...BASE, human_action: "escalate" }, GENESIS_PREV_HASH));
  assert.throws(() => buildRecord({ ...BASE, agent_id: null }, GENESIS_PREV_HASH));
  assert.throws(() => buildRecord({ ...BASE, reviewer_role: null }, GENESIS_PREV_HASH));
  assert.throws(() => buildRecord({ ...BASE, timestamp: "2026-02-30T00:00:00Z" }, GENESIS_PREV_HASH));
  assert.throws(() => buildRecord({ ...BASE, screen_capture: "x" }, GENESIS_PREV_HASH));
});

test("vectors meet expectations", () => {
  for (const [name, expect] of Object.entries(VECTOR_EXPECTATIONS)) {
    const report = verifyDocument(load(join(root, "vectors", name)));
    assert.equal(report.ok, expect, name + ": " + report.errors.join("; "));
  }
});

test("tenant splice is rejected", () => {
  const log = makeLog([BASE, { ...BASE, human_action: "halt", override_reason: "stop" }], "tenant-a");
  assert.equal(verifyDocument(log).ok, true);
  const spliced = structuredClone(log);
  spliced.records[1].tenant_id = "tenant-b";
  spliced.records[1].record_hash = recordDigest(spliced.records[1]);
  spliced.head_hash = spliced.records[1].record_hash;
  const report = verifyDocument(spliced);
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((e) => e.includes("cross-tenant")));
});

test("decision map validation and checks", () => {
  const dmap = load(join(root, "examples", "decision-map-example.json"));
  assert.deepEqual(validateDecisionMap(dmap), []);
  const log = load(join(root, "vectors", "valid-chain.json"));
  assert.equal(verifyDocument(log, dmap).ok, true);
  const bad = structuredClone(dmap);
  bad.decision_points[0].keystroke_logging = true;
  assert.ok(validateDecisionMap(bad).some((e) => e.includes("surveillance")));
});

test("CLI exit codes", () => {
  assert.equal(run("node", [nodeCli, "verify", "vectors/valid-chain.json"]).status, 0);
  assert.equal(run("node", [nodeCli, "verify", "vectors/deleted-record.json"]).status, 1);
  assert.equal(run("node", [nodeCli, "verify", "vectors/missing.json"]).status, 2);
  assert.equal(run("node", [nodeCli, "verify-vectors"]).status, 0);
  assert.equal(run("node", [nodeCli, "validate-map", "examples/decision-map-example.json"]).status, 0);
});

test("append refuses a broken log", () => {
  const dir = mkdtempSync(join(tmpdir(), "ovr-"));
  const bad = join(dir, "bad.json");
  writeFileSync(bad, readFileSync(join(root, "vectors", "reordered-chain.json")));
  const r = run("node", [nodeCli, "append", "--log", bad, "--decision-point", "intake.release", "--owner", "shared",
    "--agent-id", "a", "--proposed-action", "x", "--human-action", "approve", "--reviewer-role", "human reviewer"]);
  assert.equal(r.status, 1);
});

test("receipt export verifies with sha256-compliance-receipts", { skip: !existsSync(seed2) }, () => {
  const dir = mkdtempSync(join(tmpdir(), "ovr-"));
  const out = join(dir, "receipts.json");
  const r = run("node", [nodeCli, "export-receipts", "--log", "vectors/valid-chain.json", "--out", out]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(run("python3", [join(seed2, "cli", "receipts.py"), "verify", out]).status, 0);
  assert.equal(run("node", [join(seed2, "cli", "receipts.mjs"), "verify", out]).status, 0);
  const chain = toReceiptChain(load(join(root, "vectors", "valid-chain.json")));
  assert.equal(chain.receipts.length, 4);
});

test("README quickstart runs verbatim", () => {
  const readme = readFileSync(join(root, "README.md"), "utf8");
  const m = readme.match(/## 30-second quickstart.*?\x60\x60\x60bash\n(.*?)\x60\x60\x60/s);
  assert.ok(m, "quickstart block found");
  const r = spawnSync("bash", ["-c", m[1]], { cwd: root, encoding: "utf8" });
  try {
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.ok(r.stdout.includes("PASS"));
  } finally {
    for (const f of ["override-log.json", "receipts-export.json"]) {
      if (existsSync(join(root, f))) unlinkSync(join(root, f));
    }
  }
});

test("python CLI is present", () => {
  assert.ok(existsSync(pyCli));
});
