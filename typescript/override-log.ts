#!/usr/bin/env node
/**
 * human-override-log-spec: logger and verifier for human-versus-agent decision records.
 * Node.js 18+ using node:crypto only. Zero npm dependencies. Zero network calls.
 *
 * Records are linked as SHA-256 hash-chained tamper-evident receipts, not a SEC
 * Rule 17a-4 compliant recordkeeping archive.
 * A documented human-review record, not legal advice or a certification.
 *
 * TypeScript source. The runnable build is typescript/override-log.mjs, which has the same
 * logic with the type annotations removed.
 */
import { createHash } from "node:crypto";

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type JsonObject = { [key: string]: any };
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const SCHEMA_VERSION = "1.0";
export const GENESIS_PREV_HASH = "0".repeat(64);
export const HASH_ALGORITHM = "sha256";
export const RECORDKEEPING_NOTE =
  "SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.";
export const SCOPE = "A documented human-review record, not legal advice or a certification.";
const MAX_SAFE_INT = 9007199254740991;

export const OWNERS = ["human", "agent", "shared"];
export const HUMAN_ACTIONS = ["approve", "override", "halt", "escalate"];
export const APPEAL_STATUSES = ["none", "requested", "under_review", "upheld", "overturned", "withdrawn"];
const REASON_REQUIRED_ACTIONS = ["override", "halt"];

const RECORD_FIELDS = [
  "schema_version",
  "record_id",
  "timestamp",
  "decision_point",
  "owner",
  "agent_id",
  "proposed_action",
  "human_action",
  "override_reason",
  "reviewer_role",
  "escalation_to",
  "appeal_status",
  "prev_hash",
  "record_hash",
];
const OPTIONAL_RECORD_FIELDS = ["tenant_id"];
const LOG_FIELDS = ["schema_version", "record_count", "head_hash", "records"];
const OPTIONAL_LOG_FIELDS = ["tenant_id"];

const MAP_FIELDS = ["schema_version", "map_id", "decision_points"];
const OPTIONAL_MAP_FIELDS = ["title", "tenant_id"];
const DECISION_POINT_FIELDS = ["decision_point", "owner"];
const OPTIONAL_DECISION_POINT_FIELDS = ["description", "agent_id", "escalation_to", "reviewer_role"];

// Privacy floor: reviewer surveillance data is never recorded. Any key whose
// normalized name contains one of these fragments is rejected, at any depth.
export const SURVEILLANCE_FRAGMENTS = [
  "keystroke",
  "keylog",
  "keypress",
  "typing",
  "screen",
  "screenshot",
  "mouse",
  "cursor",
  "click",
  "webcam",
  "camera",
  "video",
  "audio",
  "microphone",
  "biometric",
  "fingerprint",
  "faceprint",
  "facial",
  "iris",
  "retina",
  "voiceprint",
  "gaze",
  "eyetrack",
  "pupil",
  "heartrate",
  "heart_rate",
  "pulse",
  "locationtrack",
  "gps",
  "geolocation",
  "surveillance",
  "monitoring",
  "productivity",
  "idle",
  "attention",
];

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]*$/;
const TENANT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const TIMESTAMP_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const ID_RULE =
  "1 to 80 characters of letters, digits, dot, underscore, colon, or hyphen";
const DP_RULE =
  "1 to 120 characters of letters, digits, dot, underscore, colon, or hyphen";

export const VECTOR_EXPECTATIONS = {
  "valid-chain.json": true,
  "tampered-field.json": false,
  "deleted-record.json": false,
  "reordered-chain.json": false,
  "invalid-schema.json": false,
  "forbidden-surveillance-field.json": false,
};

export class OverrideLogError extends Error {}

// ---------------------------------------------------------------- canonical JSON

function compareCodePoints(a: string, b: string): number {
  const aa = Array.from(a);
  const bb = Array.from(b);
  const n = Math.min(aa.length, bb.length);
  for (let i = 0; i < n; i++) {
    const d = (aa[i] as string).codePointAt(0)! - (bb[i] as string).codePointAt(0)!;
    if (d !== 0) return d;
  }
  return aa.length - bb.length;
}

function assertJsonValue(value: any, path: string): void {
  if (value === null || typeof value === "string" || typeof value === "boolean") return;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new OverrideLogError(path + ": non-finite numbers are not allowed");
    if (!Number.isInteger(value)) throw new OverrideLogError(path + ": non-integer numbers are not allowed in canonical JSON");
    if (Math.abs(value) > MAX_SAFE_INT) {
      throw new OverrideLogError(path + ": integer is outside the safe range for cross-language hashing");
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item: any, i: number) => assertJsonValue(item, path + "[" + i + "]"));
    return;
  }
  if (typeof value === "object") {
    for (const key of Object.keys(value)) assertJsonValue(value[key], path + "." + key);
    return;
  }
  throw new OverrideLogError(path + ": unsupported JSON value type");
}

function serialize(value: any): string {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && Object.is(value, -0)) return "0";
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(serialize).join(",") + "]";
  const keys = Object.keys(value).sort(compareCodePoints);
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + serialize(value[k])).join(",") + "}";
}

export function canonicalJson(value: any): string {
  assertJsonValue(value, "$");
  return serialize(value);
}

export function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export function recordDigest(record: JsonObject): string {
  const body: JsonObject = {};
  for (const key of Object.keys(record)) {
    if (key !== "record_hash") body[key] = record[key];
  }
  return sha256Hex(canonicalJson(body));
}

function orNull(value: any): any {
  return value === undefined ? null : value;
}

export function deriveRecordId(fields: JsonObject, prevHash: string): string {
  const material = {
    decision_point: orNull(fields.decision_point),
    human_action: orNull(fields.human_action),
    prev_hash: prevHash,
    proposed_action: orNull(fields.proposed_action),
    tenant_id: orNull(fields.tenant_id),
    timestamp: orNull(fields.timestamp),
  };
  return "ovr_" + sha256Hex(canonicalJson(material)).slice(0, 24);
}

function utcNow() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

// ---------------------------------------------------------------- field checks

function isObject(value: any): boolean {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function timestampOk(value: any): boolean {
  if (typeof value !== "string" || !TIMESTAMP_RE.test(value)) return false;
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return false;
  return parsed.toISOString().replace(/\.\d{3}Z$/, "Z") === value;
}

function isText(value: any, maxLen = 2000, minLen = 1): boolean {
  return typeof value === "string" && value.length >= minLen && value.length <= maxLen;
}

function isId(value: any, maxLen: number): boolean {
  return typeof value === "string" && value.length >= 1 && value.length <= maxLen && ID_RE.test(value);
}

function isHex64(value: any): boolean {
  return typeof value === "string" && HEX64_RE.test(value);
}

function sortedKeys(obj: JsonObject): string[] {
  return Object.keys(obj).sort(compareCodePoints);
}

export function surveillanceKeys(value: any, path = "$"): string[] {
  const found: string[] = [];
  if (isObject(value)) {
    for (const key of Object.keys(value)) {
      const norm = key.toLowerCase().replace(/[^a-z0-9_]/g, "");
      if (SURVEILLANCE_FRAGMENTS.some((fragment) => norm.includes(fragment))) found.push(path + "." + key);
      found.push(...surveillanceKeys(value[key], path + "." + key));
    }
  } else if (Array.isArray(value)) {
    value.forEach((item: any, i: number) => found.push(...surveillanceKeys(item, path + "[" + i + "]")));
  }
  return found;
}

function tenantError(tenantId: any): string | null {
  if (typeof tenantId !== "string" || !tenantId) return "tenant_id must be a non-empty string";
  if (tenantId.length > 64 || !TENANT_RE.test(tenantId)) {
    return "tenant_id may use letters, digits, dot, underscore, and hyphen (1 to 64 characters)";
  }
  return null;
}

function checkTenant(tenantId: any): void {
  const err = tenantError(tenantId);
  if (err) throw new OverrideLogError(err);
}

function q(value: any): string {
  return JSON.stringify(value === undefined ? null : value);
}

export function recordFieldErrors(record: JsonObject, label: string): string[] {
  const errors: string[] = [];
  const missing = RECORD_FIELDS.filter((f) => !(f in record));
  if (missing.length) errors.push(label + ": missing fields: " + missing.join(", "));
  const allowed = new Set([...RECORD_FIELDS, ...OPTIONAL_RECORD_FIELDS]);
  const extra = sortedKeys(record).filter((k) => !allowed.has(k));
  if (extra.length) errors.push(label + ": unexpected fields: " + extra.join(", "));
  for (const path of surveillanceKeys(record, label)) {
    errors.push(path + ": reviewer surveillance fields are not allowed");
  }
  if (missing.length) return errors;
  if (record.schema_version !== SCHEMA_VERSION) errors.push(label + ': schema_version must be "' + SCHEMA_VERSION + '"');
  if (!isId(record.record_id, 80)) errors.push(label + ": record_id must be " + ID_RULE);
  if (!timestampOk(record.timestamp)) errors.push(label + ": timestamp must be a real UTC timestamp YYYY-MM-DDTHH:MM:SSZ");
  if (!isId(record.decision_point, 120)) errors.push(label + ": decision_point must be " + DP_RULE);
  if (!OWNERS.includes(record.owner)) errors.push(label + ": owner must be one of human, agent, shared");
  const agent = record.agent_id;
  if (agent !== null && !isId(agent, 120)) {
    errors.push(label + ": agent_id must be null or " + DP_RULE);
  }
  if ((record.owner === "agent" || record.owner === "shared") && agent === null) {
    errors.push(label + ": agent_id is required when owner is agent or shared");
  }
  if (!isText(record.proposed_action, 2000)) {
    errors.push(label + ": proposed_action must be a string of 1 to 2000 characters");
  }
  const action = record.human_action;
  if (!HUMAN_ACTIONS.includes(action)) errors.push(label + ": human_action must be one of approve, override, halt, escalate");
  const reason = record.override_reason;
  if (reason !== null && !isText(reason, 2000)) {
    errors.push(label + ": override_reason must be null or a string of 1 to 2000 characters");
  }
  if (REASON_REQUIRED_ACTIONS.includes(action) && !isText(reason, 2000)) {
    errors.push(label + ": override_reason is required when human_action is " + action);
  }
  const role = record.reviewer_role;
  if (role !== null && !isText(role, 120)) errors.push(label + ": reviewer_role must be null or a string of 1 to 120 characters");
  if (HUMAN_ACTIONS.includes(action) && role === null) {
    errors.push(label + ": reviewer_role is required when a person records a human_action");
  }
  const esc = record.escalation_to;
  if (esc !== null && !isText(esc, 120)) errors.push(label + ": escalation_to must be null or a string of 1 to 120 characters");
  if (action === "escalate" && !isText(esc, 120)) {
    errors.push(label + ": escalation_to is required when human_action is escalate");
  }
  if (!APPEAL_STATUSES.includes(record.appeal_status)) {
    errors.push(label + ": appeal_status must be one of " + APPEAL_STATUSES.join(", "));
  }
  if ("tenant_id" in record) {
    const err = tenantError(record.tenant_id);
    if (err) errors.push(label + ": " + err);
  }
  for (const field of ["prev_hash", "record_hash"]) {
    if (!isHex64(record[field])) errors.push(label + ": " + field + " is not a lowercase SHA-256 hex digest");
  }
  return errors;
}

// ---------------------------------------------------------------- building

export function buildRecord(fields: JsonObject, prevHash: string): JsonObject {
  const allowedInput = new Set([...RECORD_FIELDS, ...OPTIONAL_RECORD_FIELDS].filter((k) => !["schema_version", "prev_hash", "record_hash"].includes(k)));
  const unknown = Object.keys(fields).filter((k) => !allowedInput.has(k)).sort(compareCodePoints);
  if (unknown.length) {
    const picked: JsonObject = {};
    for (const k of unknown) picked[k] = fields[k];
    const flagged = surveillanceKeys(picked, "record");
    let message = "unexpected fields: " + unknown.join(", ");
    if (flagged.length) message += "; reviewer surveillance fields are not allowed: " + flagged.join(", ");
    throw new OverrideLogError(message);
  }
  const record: JsonObject = {
    schema_version: SCHEMA_VERSION,
    record_id: "",
    timestamp: fields.timestamp || utcNow(),
    decision_point: orNull(fields.decision_point),
    owner: orNull(fields.owner),
    agent_id: orNull(fields.agent_id),
    proposed_action: orNull(fields.proposed_action),
    human_action: orNull(fields.human_action),
    override_reason: orNull(fields.override_reason),
    reviewer_role: orNull(fields.reviewer_role),
    escalation_to: orNull(fields.escalation_to),
    appeal_status: fields.appeal_status || "none",
    prev_hash: prevHash,
  };
  if (fields.tenant_id !== undefined && fields.tenant_id !== null) record.tenant_id = fields.tenant_id;
  record.record_id = fields.record_id || deriveRecordId(record, prevHash);
  record.record_hash = recordDigest(record);
  const errors = recordFieldErrors(record, "record");
  if (errors.length) throw new OverrideLogError(errors.join("; "));
  return record;
}

export function buildLog(records: JsonObject[], tenantId: string | null = null): JsonObject {
  const log: JsonObject = { schema_version: SCHEMA_VERSION };
  if (tenantId !== null && tenantId !== undefined) log.tenant_id = tenantId;
  log.record_count = records.length;
  log.head_hash = records.length ? records[records.length - 1].record_hash : GENESIS_PREV_HASH;
  log.records = records;
  return log;
}

// ---------------------------------------------------------------- verifying

export function extractLog(document: any): [JsonObject | null, any[]] {
  if (Array.isArray(document)) return [null, document];
  if (isObject(document) && Array.isArray(document.records)) return [document, document.records];
  if (isObject(document) && "record_hash" in document) return [null, [document]];
  throw new OverrideLogError("expected an override log object, a record object, or an array of records");
}

export function verifyDocument(
  document: any,
  decisionMap: any = null,
  expectHead: string | null = null,
  expectCount: number | null = null
): JsonObject {
  const [log, records] = extractLog(document);
  const errors: string[] = [];
  const rows: JsonObject[] = [];

  let logTenant = null;
  let tenantScoped = false;
  if (log !== null) {
    const allowed = new Set([...LOG_FIELDS, ...OPTIONAL_LOG_FIELDS]);
    const extra = sortedKeys(log).filter((k) => !allowed.has(k));
    if (extra.length) errors.push("log: unexpected fields: " + extra.join(", "));
    const logOnly: JsonObject = {};
    for (const k of Object.keys(log)) if (k !== "records") logOnly[k] = log[k];
    for (const path of surveillanceKeys(logOnly, "log")) {
      errors.push(path + ": reviewer surveillance fields are not allowed");
    }
    const missing = LOG_FIELDS.filter((f) => !(f in log));
    if (missing.length) errors.push("log: missing fields: " + missing.join(", "));
    if (log.schema_version !== SCHEMA_VERSION) errors.push('log: schema_version must be "' + SCHEMA_VERSION + '"');
    if (log.record_count !== records.length) {
      errors.push("log: record_count is " + JSON.stringify(log.record_count ?? null) + ", expected " + records.length);
    }
    if (records.length) {
      const last = isObject(records[records.length - 1]) ? records[records.length - 1].record_hash : null;
      if (log.head_hash !== last) errors.push("log: head_hash does not match the last record_hash");
    } else if (log.head_hash !== GENESIS_PREV_HASH) {
      errors.push("log: empty log head_hash must be the genesis value");
    }
    if ("tenant_id" in log) {
      tenantScoped = true;
      logTenant = log.tenant_id;
      const err = tenantError(logTenant);
      if (err) errors.push("log: " + err);
    }
  }
  if (!records.length) errors.push("log contains no records");

  if (log === null && records.length) {
    const first = records[0];
    if (isObject(first) && "tenant_id" in first) {
      tenantScoped = true;
      logTenant = first.tenant_id;
    }
  }

  let mapPoints = null;
  if (decisionMap !== null) {
    const mapErrors = validateDecisionMap(decisionMap);
    for (const e of mapErrors) errors.push("decision map: " + e);
    mapPoints = new Map<string, JsonObject>();
    const points = isObject(decisionMap) && Array.isArray(decisionMap.decision_points) ? decisionMap.decision_points : [];
    for (const d of points) {
      if (isObject(d) && typeof d.decision_point === "string") mapPoints.set(d.decision_point, d);
    }
  }

  const seenIds = new Map<string, number>();
  let expectedPrev = GENESIS_PREV_HASH;
  records.forEach((record: any, index: number) => {
    const label = "record " + index;
    if (!isObject(record)) {
      errors.push(label + ": not a JSON object");
      rows.push({ index, record_id: null, ok: false });
      expectedPrev = "";
      return;
    }
    const before = errors.length;
    errors.push(...recordFieldErrors(record, label));

    const hasTenant = "tenant_id" in record;
    if (tenantScoped && !hasTenant) {
      errors.push(label + ": tenant_id is missing from a tenant-scoped log");
    } else if (!tenantScoped && hasTenant) {
      errors.push(label + ": tenant_id " + q(record.tenant_id) + " appears in a log that is not tenant-scoped");
    } else if (tenantScoped && hasTenant && record.tenant_id !== logTenant) {
      errors.push(
        label + ": tenant_id " + q(record.tenant_id) + " does not match log tenant " + q(logTenant) + " (cross-tenant splice)"
      );
    }

    const prev = record.prev_hash;
    if (isHex64(prev) && prev !== expectedPrev) {
      if (index === 0) errors.push(label + ": prev_hash is not the genesis value");
      else errors.push(label + ": prev_hash does not match the previous record_hash (broken link)");
    }

    const stored = record.record_hash;
    let recomputed = null;
    try {
      recomputed = recordDigest(record);
    } catch (exc: any) {
      errors.push(label + ": record cannot be canonicalized: " + exc.message);
    }
    if (isHex64(stored) && recomputed !== null && stored !== recomputed) {
      errors.push(label + ": record_hash does not match the recomputed SHA-256 (edited field)");
    }

    const rid = record.record_id;
    if (typeof rid === "string") {
      if (seenIds.has(rid)) {
        errors.push(label + ": record_id " + q(rid) + " is already used by record " + seenIds.get(rid));
      } else {
        seenIds.set(rid, index);
      }
    }

    if (mapPoints !== null) {
      const dp = record.decision_point;
      if (typeof dp === "string") {
        if (!mapPoints.has(dp)) {
          errors.push(label + ": decision_point " + q(dp) + " is not in the decision map");
        } else if ((mapPoints.get(dp) as JsonObject).owner !== record.owner) {
          errors.push(
            label + ": owner " + q(record.owner) + " does not match decision map owner " + q((mapPoints.get(dp) as JsonObject).owner) +
              " for " + q(dp)
          );
        }
      }
    }

    rows.push({
      index,
      record_id: rid ?? null,
      decision_point: record.decision_point ?? null,
      owner: record.owner ?? null,
      human_action: record.human_action ?? null,
      tenant_id: record.tenant_id ?? null,
      stored_hash: stored ?? null,
      recomputed_hash: recomputed,
      ok: errors.length === before,
    });
    expectedPrev = typeof stored === "string" ? stored : "";
  });

  if (log === null && records.length === 1 && isObject(records[0])) {
    const prev = records[0].prev_hash;
    if (isHex64(prev) && prev !== GENESIS_PREV_HASH && errors.length === 0) {
      errors.push("record 0: this record is not first in its chain, so its prev_hash link needs the full log");
    }
  }

  const head = records.length && isObject(records[records.length - 1]) ? records[records.length - 1].record_hash ?? null : null;
  if (expectHead !== null && head !== expectHead) {
    errors.push("head_hash does not match --expect-head (newest records may be missing or the log was rewritten)");
  }
  if (expectCount !== null && records.length !== expectCount) {
    errors.push("record count " + records.length + " does not match --expect-count " + expectCount);
  }

  const ok = errors.length === 0;
  return {
    ok,
    result: ok ? "PASS" : "FAIL",
    record_count: records.length,
    tenant_id: tenantScoped ? logTenant : null,
    head_hash: head,
    errors,
    rows,
    recordkeeping_note: RECORDKEEPING_NOTE,
    scope: SCOPE,
  };
}

// ---------------------------------------------------------------- decision map

export function validateDecisionMap(document: any): string[] {
  const errors: string[] = [];
  if (!isObject(document)) return ["decision map: not a JSON object"];
  const missing = MAP_FIELDS.filter((f) => !(f in document));
  if (missing.length) errors.push("decision map: missing fields: " + missing.join(", "));
  const allowed = new Set([...MAP_FIELDS, ...OPTIONAL_MAP_FIELDS]);
  const extra = sortedKeys(document).filter((k) => !allowed.has(k));
  if (extra.length) errors.push("decision map: unexpected fields: " + extra.join(", "));
  for (const path of surveillanceKeys(document, "decision map")) {
    errors.push(path + ": reviewer surveillance fields are not allowed");
  }
  if (document.schema_version !== SCHEMA_VERSION) errors.push('decision map: schema_version must be "' + SCHEMA_VERSION + '"');
  if (!isId(document.map_id, 120)) errors.push("decision map: map_id must be " + DP_RULE);
  if ("title" in document && !isText(document.title, 200)) {
    errors.push("decision map: title must be a string of 1 to 200 characters");
  }
  if ("tenant_id" in document) {
    const err = tenantError(document.tenant_id);
    if (err) errors.push("decision map: " + err);
  }
  const points = document.decision_points;
  if (!Array.isArray(points) || !points.length) {
    errors.push("decision map: decision_points must be a non-empty array");
    return errors;
  }
  const seen = new Set<string>();
  const allowedDp = new Set([...DECISION_POINT_FIELDS, ...OPTIONAL_DECISION_POINT_FIELDS]);
  points.forEach((point: any, i: number) => {
    const label = "decision_points[" + i + "]";
    if (!isObject(point)) {
      errors.push(label + ": not a JSON object");
      return;
    }
    const miss = DECISION_POINT_FIELDS.filter((f) => !(f in point));
    if (miss.length) errors.push(label + ": missing fields: " + miss.join(", "));
    const extraDp = sortedKeys(point).filter((k) => !allowedDp.has(k));
    if (extraDp.length) errors.push(label + ": unexpected fields: " + extraDp.join(", "));
    const dp = point.decision_point;
    if (!isId(dp, 120)) {
      errors.push(label + ": decision_point must be " + DP_RULE);
    } else if (seen.has(dp)) {
      errors.push(label + ": decision_point " + q(dp) + " is listed more than once");
    } else {
      seen.add(dp);
    }
    const owner = point.owner;
    if (!OWNERS.includes(owner)) errors.push(label + ": owner must be one of human, agent, shared");
    if ("description" in point && !isText(point.description, 2000)) {
      errors.push(label + ": description must be a string of 1 to 2000 characters");
    }
    const agent = point.agent_id;
    if (agent !== undefined && agent !== null && !isId(agent, 120)) {
      errors.push(label + ": agent_id must be null or " + DP_RULE);
    }
    if ((owner === "agent" || owner === "shared") && !agent) {
      errors.push(label + ": agent_id is required when owner is agent or shared");
    }
    for (const field of ["escalation_to", "reviewer_role"]) {
      if (field in point && point[field] !== null && !isText(point[field], 120)) {
        errors.push(label + ": " + field + " must be null or a string of 1 to 120 characters");
      }
    }
    if ((owner === "human" || owner === "shared") && !point.escalation_to) {
      errors.push(
        label + ": escalation_to is required when owner is human or shared, so every human-owned decision names a person to escalate to"
      );
    }
  });
  return errors;
}

// ---------------------------------------------------------------- receipts bridge

export function toReceiptChain(document: any, tenantId: string | null = null): JsonObject {
  const report = verifyDocument(document);
  if (!report.ok) {
    throw new OverrideLogError("refusing to export a log that does not verify: " + report.errors.join("; "));
  }
  const [, records] = extractLog(document);
  const logTenant = report.tenant_id;
  const tenant = tenantId || logTenant || "default";
  if (tenantId && logTenant && tenantId !== logTenant) {
    throw new OverrideLogError("--tenant " + tenantId + " does not match the log tenant " + logTenant);
  }
  checkTenant(tenant);
  const receipts: JsonObject[] = [];
  let prev = GENESIS_PREV_HASH;
  records.forEach((record: JsonObject, sequence: number) => {
    const payload = record;
    const payloadSha = sha256Hex(canonicalJson(payload));
    const recordedAt = record.timestamp;
    const material = canonicalJson({
      payload_sha256: payloadSha,
      recorded_at: recordedAt,
      sequence,
      tenant_id: tenant,
    });
    const receipt: JsonObject = {
      schema_version: SCHEMA_VERSION,
      receipt_id: "rcpt_" + sha256Hex(material).slice(0, 24),
      tenant_id: tenant,
      sequence,
      prev_hash: prev,
      recorded_at: recordedAt,
      event_type: "human_override",
      payload,
      payload_sha256: payloadSha,
      hash_algorithm: HASH_ALGORITHM,
      recordkeeping_note: RECORDKEEPING_NOTE,
      scope: SCOPE,
    };
    receipt.receipt_hash = sha256Hex(canonicalJson(receipt));
    prev = receipt.receipt_hash;
    receipts.push(receipt);
  });
  return {
    schema_version: SCHEMA_VERSION,
    tenant_id: tenant,
    receipt_count: receipts.length,
    head_hash: receipts.length ? receipts[receipts.length - 1].receipt_hash : GENESIS_PREV_HASH,
    receipts,
  };
}

// ---------------------------------------------------------------- CLI

function readText(path: string): string {
  return readFileSync(path === "-" ? 0 : path, "utf8");
}

export function loadJson(path: string): any {
  const raw = readText(path);
  try {
    return JSON.parse(raw);
  } catch (exc: any) {
    throw new OverrideLogError("could not read JSON: " + exc.message);
  }
}

function writeJson(path: string | null | undefined, document: any): void {
  const text = JSON.stringify(document, null, 2) + "\n";
  if (path) writeFileSync(path, text, "utf8");
  else process.stdout.write(text);
}

const VALUE_FLAGS = new Set([
  "record-file",
  "decision-point",
  "owner",
  "agent-id",
  "proposed-action",
  "human-action",
  "override-reason",
  "reviewer-role",
  "escalation-to",
  "appeal-status",
  "timestamp",
  "record-id",
  "map",
  "out",
  "tenant",
  "log",
  "expect-head",
  "expect-count",
]);
const BOOL_FLAGS = new Set(["json", "help", "h"]);

function parseArgs(argv: string[]): JsonObject {
  const args: JsonObject = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith("--")) {
      let name = token.slice(2);
      let value = null;
      const eq = name.indexOf("=");
      if (eq !== -1) {
        value = name.slice(eq + 1);
        name = name.slice(0, eq);
      }
      if (BOOL_FLAGS.has(name)) {
        args[name] = true;
        continue;
      }
      if (!VALUE_FLAGS.has(name)) throw new OverrideLogError("unknown option --" + name);
      if (value === null) {
        i++;
        if (i >= argv.length) throw new OverrideLogError("option --" + name + " needs a value");
        value = argv[i];
      }
      args[name] = value;
    } else if (token === "-h") {
      args.help = true;
    } else {
      args._.push(token);
    }
  }
  return args;
}

const FIELD_FLAGS = {
  "decision-point": "decision_point",
  owner: "owner",
  "agent-id": "agent_id",
  "proposed-action": "proposed_action",
  "human-action": "human_action",
  "override-reason": "override_reason",
  "reviewer-role": "reviewer_role",
  "escalation-to": "escalation_to",
  "appeal-status": "appeal_status",
  timestamp: "timestamp",
  "record-id": "record_id",
};

function fieldsFromArgs(args: JsonObject): JsonObject {
  const fields: JsonObject = {};
  if (args["record-file"]) {
    const loaded = loadJson(args["record-file"]);
    if (!isObject(loaded)) throw new OverrideLogError("--record-file must contain a JSON object");
    Object.assign(fields, loaded);
  }
  for (const [flag, key] of Object.entries(FIELD_FLAGS)) {
    if (args[flag] !== undefined) fields[key] = args[flag];
  }
  for (const key of ["prev_hash", "record_hash", "schema_version"]) {
    if (key in fields) throw new OverrideLogError(key + " is set by the logger and cannot be supplied");
  }
  return fields;
}

function checkMapForRecord(mapPath: string | undefined, record: JsonObject): void {
  if (!mapPath) return;
  const decisionMap = loadJson(mapPath);
  const errors = validateDecisionMap(decisionMap);
  if (errors.length) throw new OverrideLogError("decision map is not valid: " + errors.join("; "));
  const points = new Map<string, JsonObject>(decisionMap.decision_points.map((d: JsonObject) => [d.decision_point, d]));
  const dp = record.decision_point;
  if (!points.has(dp)) throw new OverrideLogError("decision_point " + q(dp) + " is not in the decision map");
  if ((points.get(dp) as JsonObject).owner !== record.owner) {
    throw new OverrideLogError(
      "owner " + q(record.owner) + " does not match decision map owner " + q((points.get(dp) as JsonObject).owner) + " for " + q(dp)
    );
  }
}

function cmdLog(args: JsonObject): number {
  const fields = fieldsFromArgs(args);
  if (args.tenant) fields.tenant_id = args.tenant;
  const record = buildRecord(fields, GENESIS_PREV_HASH);
  checkMapForRecord(args.map, record);
  const log = buildLog([record], record.tenant_id ?? null);
  writeJson(args.out, log);
  if (args.out) {
    console.log("created " + args.out);
    console.log("record_hash " + record.record_hash);
    console.log(RECORDKEEPING_NOTE);
  }
  return 0;
}

function cmdAppend(args: JsonObject): number {
  if (!args.log) throw new OverrideLogError("append needs --log");
  const document = loadJson(args.log);
  const report = verifyDocument(document);
  if (!report.ok) {
    console.error("FAIL: refusing to append to a log that does not verify");
    for (const err of report.errors) console.error("  - " + err);
    return 1;
  }
  const [, records] = extractLog(document);
  const fields = fieldsFromArgs(args);
  const logTenant = report.tenant_id;
  if (logTenant !== null) {
    if (args.tenant !== undefined && args.tenant !== logTenant) {
      throw new OverrideLogError("tenant_id " + args.tenant + " does not match the log tenant " + logTenant);
    }
    fields.tenant_id = logTenant;
  } else if (args.tenant !== undefined) {
    throw new OverrideLogError("cannot add tenant_id to a log that is not tenant-scoped");
  }
  const record = buildRecord(fields, records[records.length - 1].record_hash);
  checkMapForRecord(args.map, record);
  const updated = buildLog([...records, record], logTenant);
  const out = args.out || (args.log === "-" ? null : args.log);
  writeJson(out, updated);
  if (out) {
    console.log("appended " + out);
    console.log("record_hash " + record.record_hash);
    console.log(RECORDKEEPING_NOTE);
  }
  return 0;
}

export function printReport(report: JsonObject): void {
  console.log(report.result);
  console.log("records: " + report.record_count);
  if (report.tenant_id) console.log("tenant_id: " + report.tenant_id);
  if (report.head_hash) console.log("head_hash: " + report.head_hash);
  for (const row of report.rows as JsonObject[]) {
    const status = row.ok ? "ok" : "FAIL";
    if (row.record_id === null && !("decision_point" in row)) {
      console.log("  [" + row.index + "] " + status);
      continue;
    }
    console.log(
      "  [" + row.index + "] " + row.record_id + " decision_point=" + row.decision_point + " owner=" + row.owner +
        " human_action=" + row.human_action + " " + status
    );
  }
  for (const err of report.errors as string[]) console.log("  - " + err);
  console.log(RECORDKEEPING_NOTE);
  console.log(SCOPE);
}

function cmdVerify(args: JsonObject): number {
  if (!args._[0]) throw new OverrideLogError("verify needs a path");
  const document = loadJson(args._[0]);
  const decisionMap = args.map ? loadJson(args.map) : null;
  let expectCount = null;
  if (args["expect-count"] !== undefined) {
    expectCount = Number(args["expect-count"]);
    if (!Number.isInteger(expectCount)) throw new OverrideLogError("--expect-count must be an integer");
  }
  const report = verifyDocument(document, decisionMap, args["expect-head"] ?? null, expectCount);
  if (args.json) console.log(JSON.stringify(report, null, 2));
  else printReport(report);
  return report.ok ? 0 : 1;
}

function cmdValidateMap(args: JsonObject): number {
  if (!args._[0]) throw new OverrideLogError("validate-map needs a path");
  const document = loadJson(args._[0]);
  const errors = validateDecisionMap(document);
  if (errors.length) {
    console.log("FAIL");
    for (const err of errors as string[]) console.log("  - " + err);
    console.log(SCOPE);
    return 1;
  }
  console.log("PASS");
  console.log("decision_points: " + document.decision_points.length);
  for (const point of document.decision_points as JsonObject[]) console.log("  " + point.decision_point + " owner=" + point.owner);
  console.log(SCOPE);
  return 0;
}

function cmdExportReceipts(args: JsonObject): number {
  if (!args.log) throw new OverrideLogError("export-receipts needs --log");
  const chain = toReceiptChain(loadJson(args.log), args.tenant ?? null);
  writeJson(args.out, chain);
  if (args.out) {
    console.log("exported " + args.out);
    console.log("head_hash " + chain.head_hash);
    console.log(RECORDKEEPING_NOTE);
  }
  return 0;
}

function cmdCanonical(args: JsonObject): number {
  if (!args._[0]) throw new OverrideLogError("canonical needs a path");
  process.stdout.write(canonicalJson(loadJson(args._[0])) + "\n");
  return 0;
}

function cmdVerifyVectors(args: JsonObject): number {
  const here = dirname(fileURLToPath(import.meta.url));
  const directory = args._[0] || join(here, "..", "vectors");
  let failures = 0;
  let checked = 0;
  for (const [name, expectPass] of Object.entries(VECTOR_EXPECTATIONS)) {
    checked++;
    const path = join(directory, name);
    let report: JsonObject;
    try {
      report = verifyDocument(JSON.parse(readFileSync(path, "utf8")));
    } catch (exc: any) {
      console.log("FAIL " + name + ": " + exc.message);
      failures++;
      continue;
    }
    const passed = Boolean(report.ok);
    if (passed === expectPass) {
      console.log("OK " + name + ": " + (expectPass ? "PASS" : "FAIL as expected"));
    } else {
      failures++;
      console.log("FAIL " + name + ": expected " + (expectPass ? "PASS" : "FAIL") + ", got " + (passed ? "PASS" : "FAIL"));
    }
  }
  if (failures) {
    console.log("verify-vectors: " + (checked - failures) + "/" + checked + " expectations met");
    return 1;
  }
  console.log("verify-vectors: " + checked + "/" + checked + " expectations met");
  return 0;
}

function usage() {
  console.error(
    "Usage: node typescript/override-log.mjs <log|append|verify|validate-map|export-receipts|canonical|verify-vectors> [options]"
  );
}

export function main(argv: string[]): number {
  const command = argv[0];
  try {
    const args = parseArgs(argv.slice(1));
    if (args.help) {
      usage();
      return 0;
    }
    if (command === "log") return cmdLog(args);
    if (command === "append") return cmdAppend(args);
    if (command === "verify") return cmdVerify(args);
    if (command === "validate-map") return cmdValidateMap(args);
    if (command === "export-receipts") return cmdExportReceipts(args);
    if (command === "canonical") return cmdCanonical(args);
    if (command === "verify-vectors") return cmdVerifyVectors(args);
    usage();
    return 2;
  } catch (exc: any) {
    if (exc instanceof OverrideLogError || (exc && (exc.code === "ENOENT" || exc.code === "EISDIR"))) {
      console.error("error: " + exc.message);
      return 2;
    }
    throw exc;
  }
}

const isDirect = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isDirect) process.exit(main(process.argv.slice(2)));
