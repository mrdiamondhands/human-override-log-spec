#!/usr/bin/env python3
"""human-override-log-spec: logger and verifier for human-versus-agent decision records.

Python 3.10+ standard library only. Zero network calls. Writes only local files.

Records are linked as SHA-256 hash-chained tamper-evident receipts, not a SEC
Rule 17a-4 compliant recordkeeping archive.
A documented human-review record, not legal advice or a certification.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0"
GENESIS_PREV_HASH = "0" * 64
HASH_ALGORITHM = "sha256"
RECORDKEEPING_NOTE = (
    "SHA-256 hash-chained tamper-evident receipts, "
    "not a SEC Rule 17a-4 compliant recordkeeping archive."
)
SCOPE = "A documented human-review record, not legal advice or a certification."
MAX_SAFE_INT = 9007199254740991

OWNERS = ("human", "agent", "shared")
HUMAN_ACTIONS = ("approve", "override", "halt", "escalate")
APPEAL_STATUSES = ("none", "requested", "under_review", "upheld", "overturned", "withdrawn")
REASON_REQUIRED_ACTIONS = ("override", "halt")

RECORD_FIELDS = (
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
)
OPTIONAL_RECORD_FIELDS = ("tenant_id",)
LOG_FIELDS = ("schema_version", "record_count", "head_hash", "records")
OPTIONAL_LOG_FIELDS = ("tenant_id",)

MAP_FIELDS = ("schema_version", "map_id", "decision_points")
OPTIONAL_MAP_FIELDS = ("title", "tenant_id")
DECISION_POINT_FIELDS = ("decision_point", "owner")
OPTIONAL_DECISION_POINT_FIELDS = ("description", "agent_id", "escalation_to", "reviewer_role")

# Privacy floor: reviewer surveillance data is never recorded. Any key whose
# normalized name contains one of these fragments is rejected, at any depth.
SURVEILLANCE_FRAGMENTS = (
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
)

ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
TENANT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
TIMESTAMP_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

VECTOR_EXPECTATIONS = {
    "valid-chain.json": True,
    "tampered-field.json": False,
    "deleted-record.json": False,
    "reordered-chain.json": False,
    "invalid-schema.json": False,
    "forbidden-surveillance-field.json": False,
}


class OverrideLogError(ValueError):
    """Input or format error."""


# ---------------------------------------------------------------- canonical JSON

def _assert_json_value(value: Any, path: str) -> None:
    if value is None or isinstance(value, str) or isinstance(value, bool):
        return
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INT:
            raise OverrideLogError(f"{path}: integer is outside the safe range for cross-language hashing")
        return
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise OverrideLogError(f"{path}: non-finite numbers are not allowed")
        if value == 0.0:
            return
        if value.is_integer() and abs(value) <= MAX_SAFE_INT:
            return
        raise OverrideLogError(f"{path}: non-integer numbers are not allowed in canonical JSON")
    if isinstance(value, list):
        for i, item in enumerate(value):
            _assert_json_value(item, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise OverrideLogError(f"{path}: object keys must be strings")
            _assert_json_value(item, f"{path}.{key}")
        return
    raise OverrideLogError(f"{path}: unsupported JSON value type {type(value).__name__}")


def normalize_numbers(value: Any) -> Any:
    """Turn integral floats into ints so Python and JavaScript serialize them the same way."""
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if value == 0.0:
            return 0
        if value.is_integer():
            return int(value)
        return value
    if isinstance(value, list):
        return [normalize_numbers(item) for item in value]
    if isinstance(value, dict):
        return {key: normalize_numbers(item) for key, item in value.items()}
    return value


def canonical_json(obj: Any) -> str:
    """UTF-8 JSON with keys sorted by Unicode code point and compact separators."""
    obj = normalize_numbers(obj)
    _assert_json_value(obj, "$")
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def record_digest(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "record_hash"}
    return sha256_hex(canonical_json(body))


def derive_record_id(fields: dict[str, Any], prev_hash: str) -> str:
    material = {
        "decision_point": fields.get("decision_point"),
        "human_action": fields.get("human_action"),
        "prev_hash": prev_hash,
        "proposed_action": fields.get("proposed_action"),
        "tenant_id": fields.get("tenant_id"),
        "timestamp": fields.get("timestamp"),
    }
    return "ovr_" + sha256_hex(canonical_json(material))[:24]


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------- field checks

def _timestamp_ok(value: Any) -> bool:
    if not isinstance(value, str) or not TIMESTAMP_RE.match(value):
        return False
    try:
        parsed = dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return parsed.strftime("%Y-%m-%dT%H:%M:%SZ") == value


def _is_text(value: Any, max_len: int = 2000, min_len: int = 1) -> bool:
    return isinstance(value, str) and min_len <= len(value) <= max_len


def _normalize_key(key: str) -> str:
    return re.sub(r"[^a-z0-9_]", "", key.lower())


def surveillance_keys(value: Any, path: str = "$") -> list[str]:
    """Return paths of keys that look like reviewer surveillance fields."""
    found: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            norm = _normalize_key(str(key))
            if any(fragment in norm for fragment in SURVEILLANCE_FRAGMENTS):
                found.append(f"{path}.{key}")
            found.extend(surveillance_keys(item, f"{path}.{key}"))
    elif isinstance(value, list):
        for i, item in enumerate(value):
            found.extend(surveillance_keys(item, f"{path}[{i}]"))
    return found


def check_tenant(tenant_id: Any) -> None:
    if not isinstance(tenant_id, str) or not tenant_id:
        raise OverrideLogError("tenant_id must be a non-empty string")
    if len(tenant_id) > 64 or not TENANT_RE.match(tenant_id):
        raise OverrideLogError("tenant_id may use letters, digits, dot, underscore, and hyphen (1 to 64 characters)")


def record_field_errors(record: dict[str, Any], label: str) -> list[str]:
    """Schema-level checks for one record (not chain links)."""
    errors: list[str] = []
    missing = [f for f in RECORD_FIELDS if f not in record]
    if missing:
        errors.append(f"{label}: missing fields: {', '.join(missing)}")
    allowed = set(RECORD_FIELDS) | set(OPTIONAL_RECORD_FIELDS)
    extra = sorted(k for k in record.keys() if k not in allowed)
    if extra:
        errors.append(f"{label}: unexpected fields: {', '.join(extra)}")
    for path in surveillance_keys(record, label):
        errors.append(f"{path}: reviewer surveillance fields are not allowed")
    if missing:
        return errors
    if record["schema_version"] != SCHEMA_VERSION:
        errors.append(f'{label}: schema_version must be "{SCHEMA_VERSION}"')
    rid = record["record_id"]
    if not (isinstance(rid, str) and 1 <= len(rid) <= 80 and ID_RE.match(rid)):
        errors.append(f"{label}: record_id must be 1 to 80 characters of letters, digits, dot, underscore, colon, or hyphen")
    if not _timestamp_ok(record["timestamp"]):
        errors.append(f"{label}: timestamp must be a real UTC timestamp YYYY-MM-DDTHH:MM:SSZ")
    dp = record["decision_point"]
    if not (isinstance(dp, str) and 1 <= len(dp) <= 120 and ID_RE.match(dp)):
        errors.append(f"{label}: decision_point must be 1 to 120 characters of letters, digits, dot, underscore, colon, or hyphen")
    if record["owner"] not in OWNERS:
        errors.append(f"{label}: owner must be one of human, agent, shared")
    agent = record["agent_id"]
    if agent is not None and not (isinstance(agent, str) and 1 <= len(agent) <= 120 and ID_RE.match(agent)):
        errors.append(f"{label}: agent_id must be null or 1 to 120 characters of letters, digits, dot, underscore, colon, or hyphen")
    if record["owner"] in ("agent", "shared") and agent is None:
        errors.append(f"{label}: agent_id is required when owner is agent or shared")
    if not _is_text(record["proposed_action"], 2000):
        errors.append(f"{label}: proposed_action must be a string of 1 to 2000 characters")
    action = record["human_action"]
    if action not in HUMAN_ACTIONS:
        errors.append(f"{label}: human_action must be one of approve, override, halt, escalate")
    reason = record["override_reason"]
    if reason is not None and not _is_text(reason, 2000):
        errors.append(f"{label}: override_reason must be null or a string of 1 to 2000 characters")
    if action in REASON_REQUIRED_ACTIONS and not _is_text(reason, 2000):
        errors.append(f"{label}: override_reason is required when human_action is {action}")
    role = record["reviewer_role"]
    if role is not None and not _is_text(role, 120):
        errors.append(f"{label}: reviewer_role must be null or a string of 1 to 120 characters")
    if action in HUMAN_ACTIONS and role is None:
        errors.append(f"{label}: reviewer_role is required when a person records a human_action")
    esc = record["escalation_to"]
    if esc is not None and not _is_text(esc, 120):
        errors.append(f"{label}: escalation_to must be null or a string of 1 to 120 characters")
    if action == "escalate" and not _is_text(esc, 120):
        errors.append(f"{label}: escalation_to is required when human_action is escalate")
    if record["appeal_status"] not in APPEAL_STATUSES:
        errors.append(f"{label}: appeal_status must be one of " + ", ".join(APPEAL_STATUSES))
    if "tenant_id" in record:
        try:
            check_tenant(record["tenant_id"])
        except OverrideLogError as exc:
            errors.append(f"{label}: {exc}")
    for field in ("prev_hash", "record_hash"):
        value = record[field]
        if not (isinstance(value, str) and HEX64_RE.match(value)):
            errors.append(f"{label}: {field} is not a lowercase SHA-256 hex digest")
    return errors


# ---------------------------------------------------------------- building

def build_record(fields: dict[str, Any], prev_hash: str) -> dict[str, Any]:
    allowed_input = (set(RECORD_FIELDS) | set(OPTIONAL_RECORD_FIELDS)) - {"schema_version", "prev_hash", "record_hash"}
    unknown = sorted(k for k in fields.keys() if k not in allowed_input)
    if unknown:
        flagged = surveillance_keys({k: fields[k] for k in unknown}, "record")
        message = "unexpected fields: " + ", ".join(unknown)
        if flagged:
            message += "; reviewer surveillance fields are not allowed: " + ", ".join(flagged)
        raise OverrideLogError(message)
    record: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "record_id": "",
        "timestamp": fields.get("timestamp") or utc_now(),
        "decision_point": fields.get("decision_point"),
        "owner": fields.get("owner"),
        "agent_id": fields.get("agent_id"),
        "proposed_action": fields.get("proposed_action"),
        "human_action": fields.get("human_action"),
        "override_reason": fields.get("override_reason"),
        "reviewer_role": fields.get("reviewer_role"),
        "escalation_to": fields.get("escalation_to"),
        "appeal_status": fields.get("appeal_status") or "none",
        "prev_hash": prev_hash,
    }
    if fields.get("tenant_id") is not None:
        record["tenant_id"] = fields["tenant_id"]
    record["record_id"] = fields.get("record_id") or derive_record_id(record, prev_hash)
    record["record_hash"] = record_digest(record)
    errors = record_field_errors(record, "record")
    if errors:
        raise OverrideLogError("; ".join(errors))
    return record


def build_log(records: list[dict[str, Any]], tenant_id: str | None = None) -> dict[str, Any]:
    log: dict[str, Any] = {"schema_version": SCHEMA_VERSION}
    if tenant_id is not None:
        log["tenant_id"] = tenant_id
    log["record_count"] = len(records)
    log["head_hash"] = records[-1]["record_hash"] if records else GENESIS_PREV_HASH
    log["records"] = records
    return log


# ---------------------------------------------------------------- verifying

def extract_log(document: Any) -> tuple[dict[str, Any] | None, list[Any]]:
    if isinstance(document, list):
        return None, document
    if isinstance(document, dict) and isinstance(document.get("records"), list):
        return document, document["records"]
    if isinstance(document, dict) and "record_hash" in document:
        return None, [document]
    raise OverrideLogError("expected an override log object, a record object, or an array of records")


def verify_document(
    document: Any,
    decision_map: dict[str, Any] | None = None,
    expect_head: str | None = None,
    expect_count: int | None = None,
) -> dict[str, Any]:
    log, records = extract_log(document)
    errors: list[str] = []
    rows: list[dict[str, Any]] = []

    log_tenant: str | None = None
    tenant_scoped = False
    if log is not None:
        allowed = set(LOG_FIELDS) | set(OPTIONAL_LOG_FIELDS)
        extra = sorted(k for k in log.keys() if k not in allowed)
        if extra:
            errors.append("log: unexpected fields: " + ", ".join(extra))
        for path in surveillance_keys({k: v for k, v in log.items() if k != "records"}, "log"):
            errors.append(f"{path}: reviewer surveillance fields are not allowed")
        missing = [f for f in LOG_FIELDS if f not in log]
        if missing:
            errors.append("log: missing fields: " + ", ".join(missing))
        if log.get("schema_version") != SCHEMA_VERSION:
            errors.append(f'log: schema_version must be "{SCHEMA_VERSION}"')
        if log.get("record_count") != len(records):
            errors.append(f"log: record_count is {log.get('record_count')!r}, expected {len(records)}")
        if records:
            last = records[-1].get("record_hash") if isinstance(records[-1], dict) else None
            if log.get("head_hash") != last:
                errors.append("log: head_hash does not match the last record_hash")
        elif log.get("head_hash") != GENESIS_PREV_HASH:
            errors.append("log: empty log head_hash must be the genesis value")
        if "tenant_id" in log:
            tenant_scoped = True
            log_tenant = log["tenant_id"]
            try:
                check_tenant(log_tenant)
            except OverrideLogError as exc:
                errors.append(f"log: {exc}")
    if not records:
        errors.append("log contains no records")

    if log is None and records:
        first = records[0]
        if isinstance(first, dict) and "tenant_id" in first:
            tenant_scoped = True
            log_tenant = first["tenant_id"]

    map_points: dict[str, dict[str, Any]] | None = None
    if decision_map is not None:
        map_errors = validate_decision_map(decision_map)
        if map_errors:
            errors.extend("decision map: " + e for e in map_errors)
        map_points = {
            d["decision_point"]: d
            for d in decision_map.get("decision_points", [])
            if isinstance(d, dict) and isinstance(d.get("decision_point"), str)
        }

    seen_ids: dict[str, int] = {}
    expected_prev = GENESIS_PREV_HASH
    for index, record in enumerate(records):
        label = f"record {index}"
        if not isinstance(record, dict):
            errors.append(f"{label}: not a JSON object")
            rows.append({"index": index, "record_id": None, "ok": False})
            expected_prev = ""
            continue
        before = len(errors)
        errors.extend(record_field_errors(record, label))

        has_tenant = "tenant_id" in record
        if tenant_scoped and not has_tenant:
            errors.append(f"{label}: tenant_id is missing from a tenant-scoped log")
        elif not tenant_scoped and has_tenant:
            errors.append(f"{label}: tenant_id {json.dumps(record['tenant_id'], ensure_ascii=False)} appears in a log that is not tenant-scoped")
        elif tenant_scoped and has_tenant and record["tenant_id"] != log_tenant:
            errors.append(
                f"{label}: tenant_id {json.dumps(record['tenant_id'], ensure_ascii=False)} does not match log tenant "
                f"{json.dumps(log_tenant, ensure_ascii=False)} (cross-tenant splice)"
            )

        prev = record.get("prev_hash")
        if isinstance(prev, str) and HEX64_RE.match(prev) and prev != expected_prev:
            if index == 0:
                errors.append(f"{label}: prev_hash is not the genesis value")
            else:
                errors.append(f"{label}: prev_hash does not match the previous record_hash (broken link)")

        stored = record.get("record_hash")
        try:
            recomputed = record_digest(record)
        except OverrideLogError as exc:
            recomputed = None
            errors.append(f"{label}: record cannot be canonicalized: {exc}")
        if isinstance(stored, str) and HEX64_RE.match(stored) and recomputed is not None and stored != recomputed:
            errors.append(f"{label}: record_hash does not match the recomputed SHA-256 (edited field)")

        rid = record.get("record_id")
        if isinstance(rid, str):
            if rid in seen_ids:
                errors.append(f"{label}: record_id {json.dumps(rid)} is already used by record {seen_ids[rid]}")
            else:
                seen_ids[rid] = index

        if map_points is not None:
            dp = record.get("decision_point")
            if isinstance(dp, str):
                if dp not in map_points:
                    errors.append(f"{label}: decision_point {json.dumps(dp)} is not in the decision map")
                elif map_points[dp].get("owner") != record.get("owner"):
                    errors.append(
                        f"{label}: owner {json.dumps(record.get('owner'))} does not match decision map owner "
                        f"{json.dumps(map_points[dp].get('owner'))} for {json.dumps(dp)}"
                    )

        rows.append(
            {
                "index": index,
                "record_id": rid,
                "decision_point": record.get("decision_point"),
                "owner": record.get("owner"),
                "human_action": record.get("human_action"),
                "tenant_id": record.get("tenant_id"),
                "stored_hash": stored,
                "recomputed_hash": recomputed,
                "ok": len(errors) == before,
            }
        )
        expected_prev = stored if isinstance(stored, str) else ""

    if log is None and len(records) == 1 and isinstance(records[0], dict):
        prev = records[0].get("prev_hash")
        if isinstance(prev, str) and HEX64_RE.match(prev) and prev != GENESIS_PREV_HASH and len(errors) == 0:
            errors.append("record 0: this record is not first in its chain, so its prev_hash link needs the full log")

    head = records[-1].get("record_hash") if records and isinstance(records[-1], dict) else None
    if expect_head is not None and head != expect_head:
        errors.append("head_hash does not match --expect-head (newest records may be missing or the log was rewritten)")
    if expect_count is not None and len(records) != expect_count:
        errors.append(f"record count {len(records)} does not match --expect-count {expect_count}")

    ok = not errors
    return {
        "ok": ok,
        "result": "PASS" if ok else "FAIL",
        "record_count": len(records),
        "tenant_id": log_tenant if tenant_scoped else None,
        "head_hash": head,
        "errors": errors,
        "rows": rows,
        "recordkeeping_note": RECORDKEEPING_NOTE,
        "scope": SCOPE,
    }


# ---------------------------------------------------------------- decision map

def validate_decision_map(document: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(document, dict):
        return ["decision map: not a JSON object"]
    missing = [f for f in MAP_FIELDS if f not in document]
    if missing:
        errors.append("decision map: missing fields: " + ", ".join(missing))
    allowed = set(MAP_FIELDS) | set(OPTIONAL_MAP_FIELDS)
    extra = sorted(k for k in document.keys() if k not in allowed)
    if extra:
        errors.append("decision map: unexpected fields: " + ", ".join(extra))
    for path in surveillance_keys(document, "decision map"):
        errors.append(f"{path}: reviewer surveillance fields are not allowed")
    if document.get("schema_version") != SCHEMA_VERSION:
        errors.append(f'decision map: schema_version must be "{SCHEMA_VERSION}"')
    map_id = document.get("map_id")
    if not (isinstance(map_id, str) and 1 <= len(map_id) <= 120 and ID_RE.match(map_id)):
        errors.append("decision map: map_id must be 1 to 120 characters of letters, digits, dot, underscore, colon, or hyphen")
    if "title" in document and not _is_text(document["title"], 200):
        errors.append("decision map: title must be a string of 1 to 200 characters")
    if "tenant_id" in document:
        try:
            check_tenant(document["tenant_id"])
        except OverrideLogError as exc:
            errors.append(f"decision map: {exc}")
    points = document.get("decision_points")
    if not isinstance(points, list) or not points:
        errors.append("decision map: decision_points must be a non-empty array")
        return errors
    seen: set[str] = set()
    allowed_dp = set(DECISION_POINT_FIELDS) | set(OPTIONAL_DECISION_POINT_FIELDS)
    for i, point in enumerate(points):
        label = f"decision_points[{i}]"
        if not isinstance(point, dict):
            errors.append(f"{label}: not a JSON object")
            continue
        miss = [f for f in DECISION_POINT_FIELDS if f not in point]
        if miss:
            errors.append(f"{label}: missing fields: " + ", ".join(miss))
        extra = sorted(k for k in point.keys() if k not in allowed_dp)
        if extra:
            errors.append(f"{label}: unexpected fields: " + ", ".join(extra))
        dp = point.get("decision_point")
        if not (isinstance(dp, str) and 1 <= len(dp) <= 120 and ID_RE.match(dp)):
            errors.append(f"{label}: decision_point must be 1 to 120 characters of letters, digits, dot, underscore, colon, or hyphen")
        elif dp in seen:
            errors.append(f"{label}: decision_point {json.dumps(dp)} is listed more than once")
        else:
            seen.add(dp)
        owner = point.get("owner")
        if owner not in OWNERS:
            errors.append(f"{label}: owner must be one of human, agent, shared")
        if "description" in point and not _is_text(point["description"], 2000):
            errors.append(f"{label}: description must be a string of 1 to 2000 characters")
        agent = point.get("agent_id")
        if agent is not None and not (isinstance(agent, str) and 1 <= len(agent) <= 120 and ID_RE.match(agent)):
            errors.append(f"{label}: agent_id must be null or 1 to 120 characters of letters, digits, dot, underscore, colon, or hyphen")
        if owner in ("agent", "shared") and not agent:
            errors.append(f"{label}: agent_id is required when owner is agent or shared")
        for field in ("escalation_to", "reviewer_role"):
            if field in point and point[field] is not None and not _is_text(point[field], 120):
                errors.append(f"{label}: {field} must be null or a string of 1 to 120 characters")
        if owner in ("human", "shared") and not point.get("escalation_to"):
            errors.append(f"{label}: escalation_to is required when owner is human or shared, so every human-owned decision names a person to escalate to")
    return errors


# ---------------------------------------------------------------- receipts bridge

def to_receipt_chain(document: Any, tenant_id: str | None = None) -> dict[str, Any]:
    """Wrap each override record as the payload of a receipt-format-v1 receipt.

    The result verifies with sha256-compliance-receipts (cli/receipts.py,
    cli/receipts.mjs, browser/verify.html).
    """
    report = verify_document(document)
    if not report["ok"]:
        raise OverrideLogError("refusing to export a log that does not verify: " + "; ".join(report["errors"]))
    log, records = extract_log(document)
    log_tenant = report["tenant_id"]
    tenant = tenant_id or log_tenant or "default"
    if tenant_id and log_tenant and tenant_id != log_tenant:
        raise OverrideLogError(f"--tenant {tenant_id} does not match the log tenant {log_tenant}")
    check_tenant(tenant)
    receipts = []
    prev = GENESIS_PREV_HASH
    for sequence, record in enumerate(records):
        payload = normalize_numbers(record)
        payload_sha = sha256_hex(canonical_json(payload))
        recorded_at = record["timestamp"]
        material = canonical_json(
            {
                "payload_sha256": payload_sha,
                "recorded_at": recorded_at,
                "sequence": sequence,
                "tenant_id": tenant,
            }
        )
        receipt = {
            "schema_version": SCHEMA_VERSION,
            "receipt_id": "rcpt_" + sha256_hex(material)[:24],
            "tenant_id": tenant,
            "sequence": sequence,
            "prev_hash": prev,
            "recorded_at": recorded_at,
            "event_type": "human_override",
            "payload": payload,
            "payload_sha256": payload_sha,
            "hash_algorithm": HASH_ALGORITHM,
            "recordkeeping_note": RECORDKEEPING_NOTE,
            "scope": SCOPE,
        }
        receipt["receipt_hash"] = sha256_hex(canonical_json(receipt))
        prev = receipt["receipt_hash"]
        receipts.append(receipt)
    return {
        "schema_version": SCHEMA_VERSION,
        "tenant_id": tenant,
        "receipt_count": len(receipts),
        "head_hash": receipts[-1]["receipt_hash"] if receipts else GENESIS_PREV_HASH,
        "receipts": receipts,
    }


# ---------------------------------------------------------------- CLI

def load_json(path: str) -> Any:
    raw = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise OverrideLogError(f"could not read JSON: {exc}") from exc


def write_json(path: str | None, document: Any) -> None:
    text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    if path:
        Path(path).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _fields_from_args(args: argparse.Namespace) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    if getattr(args, "record_file", None):
        loaded = load_json(args.record_file)
        if not isinstance(loaded, dict):
            raise OverrideLogError("--record-file must contain a JSON object")
        fields.update(loaded)
    for key in (
        "decision_point",
        "owner",
        "agent_id",
        "proposed_action",
        "human_action",
        "override_reason",
        "reviewer_role",
        "escalation_to",
        "appeal_status",
        "timestamp",
        "record_id",
        "tenant_id",
    ):
        value = getattr(args, key, None)
        if value is not None:
            fields[key] = value
    for key in ("prev_hash", "record_hash", "schema_version"):
        if key in fields:
            raise OverrideLogError(f"{key} is set by the logger and cannot be supplied")
    return fields


def _check_map_for_record(map_path: str | None, record: dict[str, Any]) -> None:
    if not map_path:
        return
    decision_map = load_json(map_path)
    errors = validate_decision_map(decision_map)
    if errors:
        raise OverrideLogError("decision map is not valid: " + "; ".join(errors))
    points = {d["decision_point"]: d for d in decision_map["decision_points"]}
    dp = record["decision_point"]
    if dp not in points:
        raise OverrideLogError(f"decision_point {json.dumps(dp)} is not in the decision map")
    if points[dp]["owner"] != record["owner"]:
        raise OverrideLogError(
            f"owner {json.dumps(record['owner'])} does not match decision map owner {json.dumps(points[dp]['owner'])} for {json.dumps(dp)}"
        )


def cmd_log(args: argparse.Namespace) -> int:
    fields = _fields_from_args(args)
    if args.tenant:
        fields["tenant_id"] = args.tenant
    record = build_record(fields, GENESIS_PREV_HASH)
    _check_map_for_record(args.map, record)
    log = build_log([record], record.get("tenant_id"))
    write_json(args.out, log)
    if args.out:
        print(f"created {args.out}")
        print(f"record_hash {record['record_hash']}")
        print(RECORDKEEPING_NOTE)
    return 0


def cmd_append(args: argparse.Namespace) -> int:
    document = load_json(args.log)
    report = verify_document(document)
    if not report["ok"]:
        print("FAIL: refusing to append to a log that does not verify", file=sys.stderr)
        for err in report["errors"]:
            print(f"  - {err}", file=sys.stderr)
        return 1
    log, records = extract_log(document)
    fields = _fields_from_args(args)
    log_tenant = report["tenant_id"]
    if log_tenant is not None:
        if fields.get("tenant_id") is not None and fields["tenant_id"] != log_tenant:
            raise OverrideLogError(f"tenant_id {fields['tenant_id']} does not match the log tenant {log_tenant}")
        fields["tenant_id"] = log_tenant
    elif fields.get("tenant_id") is not None:
        raise OverrideLogError("cannot add tenant_id to a log that is not tenant-scoped")
    record = build_record(fields, records[-1]["record_hash"])
    _check_map_for_record(args.map, record)
    updated = build_log(list(records) + [record], log_tenant)
    out = args.out or (None if args.log == "-" else args.log)
    write_json(out, updated)
    if out:
        print(f"appended {out}")
        print(f"record_hash {record['record_hash']}")
        print(RECORDKEEPING_NOTE)
    return 0


def print_report(report: dict[str, Any]) -> None:
    print(report["result"])
    print(f"records: {report['record_count']}")
    if report.get("tenant_id"):
        print(f"tenant_id: {report['tenant_id']}")
    if report.get("head_hash"):
        print(f"head_hash: {report['head_hash']}")
    for row in report["rows"]:
        status = "ok" if row["ok"] else "FAIL"
        if row.get("record_id") is None and "decision_point" not in row:
            print(f"  [{row['index']}] {status}")
            continue
        print(
            f"  [{row['index']}] {row.get('record_id')} decision_point={row.get('decision_point')} "
            f"owner={row.get('owner')} human_action={row.get('human_action')} {status}"
        )
    for err in report["errors"]:
        print(f"  - {err}")
    print(RECORDKEEPING_NOTE)
    print(SCOPE)


def cmd_verify(args: argparse.Namespace) -> int:
    document = load_json(args.path)
    decision_map = load_json(args.map) if args.map else None
    report = verify_document(document, decision_map, args.expect_head, args.expect_count)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print_report(report)
    return 0 if report["ok"] else 1


def cmd_validate_map(args: argparse.Namespace) -> int:
    document = load_json(args.path)
    errors = validate_decision_map(document)
    if errors:
        print("FAIL")
        for err in errors:
            print(f"  - {err}")
        print(SCOPE)
        return 1
    print("PASS")
    print(f"decision_points: {len(document['decision_points'])}")
    for point in document["decision_points"]:
        print(f"  {point['decision_point']} owner={point['owner']}")
    print(SCOPE)
    return 0


def cmd_export_receipts(args: argparse.Namespace) -> int:
    document = load_json(args.log)
    chain = to_receipt_chain(document, args.tenant)
    write_json(args.out, chain)
    if args.out:
        print(f"exported {args.out}")
        print(f"head_hash {chain['head_hash']}")
        print(RECORDKEEPING_NOTE)
    return 0


def cmd_canonical(args: argparse.Namespace) -> int:
    document = load_json(args.path)
    sys.stdout.write(canonical_json(document) + "\n")
    return 0


def cmd_verify_vectors(args: argparse.Namespace) -> int:
    directory = Path(args.directory)
    failures = 0
    checked = 0
    for name, expect_pass in VECTOR_EXPECTATIONS.items():
        path = directory / name
        checked += 1
        if not path.is_file():
            print(f"FAIL {name}: file missing")
            failures += 1
            continue
        try:
            report = verify_document(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError, OverrideLogError) as exc:
            print(f"FAIL {name}: {exc}")
            failures += 1
            continue
        passed = bool(report["ok"])
        if passed == expect_pass:
            print(f"OK {name}: " + ("PASS" if expect_pass else "FAIL as expected"))
        else:
            failures += 1
            print(f"FAIL {name}: expected {'PASS' if expect_pass else 'FAIL'}, got {'PASS' if passed else 'FAIL'}")
    if failures:
        print(f"verify-vectors: {checked - failures}/{checked} expectations met")
        return 1
    print(f"verify-vectors: {checked}/{checked} expectations met")
    return 0


def _add_record_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--record-file", help="JSON object with record fields; flags override its values")
    p.add_argument("--decision-point")
    p.add_argument("--owner", choices=OWNERS)
    p.add_argument("--agent-id")
    p.add_argument("--proposed-action")
    p.add_argument("--human-action", choices=HUMAN_ACTIONS)
    p.add_argument("--override-reason")
    p.add_argument("--reviewer-role")
    p.add_argument("--escalation-to")
    p.add_argument("--appeal-status", choices=APPEAL_STATUSES)
    p.add_argument("--timestamp", help="UTC YYYY-MM-DDTHH:MM:SSZ (default: now)")
    p.add_argument("--record-id")
    p.add_argument("--map", help="decision map to check decision_point and owner against")
    p.add_argument("--out")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="override_log.py",
        description="Log and verify human-versus-agent decision ownership and override records.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    log = sub.add_parser("log", help="start a new override log with one record")
    _add_record_args(log)
    log.add_argument("--tenant", help="start a tenant-scoped log")
    log.set_defaults(func=cmd_log)

    append = sub.add_parser("append", help="append one record to an existing override log")
    _add_record_args(append)
    append.add_argument("--log", required=True)
    append.add_argument("--tenant", dest="tenant_id")
    append.set_defaults(func=cmd_append)

    verify = sub.add_parser("verify", help="recompute an override log and report pass/fail")
    verify.add_argument("path")
    verify.add_argument("--map", help="also check each record against this decision map")
    verify.add_argument("--expect-head")
    verify.add_argument("--expect-count", type=int)
    verify.add_argument("--json", action="store_true")
    verify.set_defaults(func=cmd_verify)

    vmap = sub.add_parser("validate-map", help="check a decision map")
    vmap.add_argument("path")
    vmap.set_defaults(func=cmd_validate_map)

    export = sub.add_parser("export-receipts", help="export the log as a receipt-format-v1 chain")
    export.add_argument("--log", required=True)
    export.add_argument("--tenant")
    export.add_argument("--out")
    export.set_defaults(func=cmd_export_receipts)

    canon = sub.add_parser("canonical", help="print the canonical JSON of a JSON file")
    canon.add_argument("path")
    canon.set_defaults(func=cmd_canonical)

    vectors = sub.add_parser("verify-vectors", help="check the golden and tamper vectors")
    vectors.add_argument(
        "directory", nargs="?", default=str(Path(__file__).resolve().parent.parent / "vectors")
    )
    vectors.set_defaults(func=cmd_verify_vectors)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except OverrideLogError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
