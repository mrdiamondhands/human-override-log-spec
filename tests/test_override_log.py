"""Tests for human-override-log-spec (Python logger, verifier, CLI, schemas, vectors)."""
from __future__ import annotations

import copy
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))
import override_log as ol  # noqa: E402

PY = ROOT / "python" / "override_log.py"
NODE = ROOT / "typescript" / "override-log.mjs"
VECTORS = ROOT / "vectors"
SCHEMAS = ROOT / "schemas"
SEED2 = ROOT.parent / "sha256-compliance-receipts"

EXPECT = dict(ol.VECTOR_EXPECTATIONS)

BASE = dict(
    decision_point="intake.release",
    owner="shared",
    agent_id="agent-intake-1",
    proposed_action="release the review summary",
    human_action="approve",
    reviewer_role="human reviewer",
    timestamp="2026-12-26T17:00:00Z",
)


def run(cmd, cwd=None):
    return subprocess.run(cmd, cwd=cwd or ROOT, text=True, capture_output=True)


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def make_log(fields_list, tenant=None):
    records = []
    prev = ol.GENESIS_PREV_HASH
    for f in fields_list:
        f = dict(f)
        if tenant:
            f["tenant_id"] = tenant
        r = ol.build_record(f, prev)
        records.append(r)
        prev = r["record_hash"]
    return ol.build_log(records, tenant)


def rechain(log):
    """Recompute every hash and link after an edit, and refresh head_hash."""
    prev = ol.GENESIS_PREV_HASH
    for r in log["records"]:
        r["prev_hash"] = prev
        r["record_hash"] = ol.record_digest(r)
        prev = r["record_hash"]
    log["head_hash"] = prev
    log["record_count"] = len(log["records"])
    return log


class SchemaCheck:
    """Small JSON Schema 2020-12 subset covering the keywords used by the published schemas."""

    def __init__(self, schema, registry):
        self.schema = schema
        self.registry = registry

    def resolve(self, ref, root):
        if ref.startswith("#/"):
            node = root
            for part in ref[2:].split("/"):
                node = node[part]
            return node, root
        target = self.registry[ref]
        return target, target

    def errors(self, instance, schema=None, root=None, path="$"):
        schema = self.schema if schema is None else schema
        root = self.schema if root is None else root
        errs = []
        if "$ref" in schema:
            target, troot = self.resolve(schema["$ref"], root)
            errs += self.errors(instance, target, troot, path)
        if "const" in schema and instance != schema["const"]:
            errs.append(f"{path}: const")
        if "enum" in schema and instance not in schema["enum"]:
            errs.append(f"{path}: enum")
        if "type" in schema:
            types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
            if not any(self._is_type(instance, t) for t in types):
                errs.append(f"{path}: type")
        if isinstance(instance, str):
            if "minLength" in schema and len(instance) < schema["minLength"]:
                errs.append(f"{path}: minLength")
            if "maxLength" in schema and len(instance) > schema["maxLength"]:
                errs.append(f"{path}: maxLength")
            if "pattern" in schema and not re.search(schema["pattern"], instance):
                errs.append(f"{path}: pattern")
        if isinstance(instance, int) and not isinstance(instance, bool):
            if "minimum" in schema and instance < schema["minimum"]:
                errs.append(f"{path}: minimum")
        if isinstance(instance, list):
            if "minItems" in schema and len(instance) < schema["minItems"]:
                errs.append(f"{path}: minItems")
            if "items" in schema:
                for i, item in enumerate(instance):
                    errs += self.errors(item, schema["items"], root, f"{path}[{i}]")
        if isinstance(instance, dict):
            for key in schema.get("required", []):
                if key not in instance:
                    errs.append(f"{path}: missing {key}")
            props = schema.get("properties", {})
            for key, value in instance.items():
                if key in props:
                    errs += self.errors(value, props[key], root, f"{path}.{key}")
                elif schema.get("additionalProperties") is False:
                    errs.append(f"{path}: unexpected {key}")
        for sub in schema.get("allOf", []):
            errs += self.errors(instance, sub, root, path)
        if "if" in schema:
            if not self.errors(instance, schema["if"], root, path):
                if "then" in schema:
                    errs += self.errors(instance, schema["then"], root, path)
            elif "else" in schema:
                errs += self.errors(instance, schema["else"], root, path)
        return errs

    @staticmethod
    def _is_type(value, t):
        if t == "object":
            return isinstance(value, dict)
        if t == "array":
            return isinstance(value, list)
        if t == "string":
            return isinstance(value, str)
        if t == "integer":
            return isinstance(value, int) and not isinstance(value, bool)
        if t == "boolean":
            return isinstance(value, bool)
        if t == "null":
            return value is None
        raise AssertionError(t)


def schema_registry():
    reg = {}
    for p in SCHEMAS.glob("*.schema.json"):
        doc = load(p)
        reg[p.name] = doc
        reg[doc["$id"]] = doc
    return reg


class CanonicalTests(unittest.TestCase):
    def test_canonical_rules(self):
        self.assertEqual(ol.canonical_json({"b": 1, "a": "é 😀"}), '{"a":"é 😀","b":1}')
        self.assertEqual(ol.canonical_json({"x": 2.0, "y": -0.0}), '{"x":2,"y":0}')
        with self.assertRaises(ol.OverrideLogError):
            ol.canonical_json({"x": 1.5})

    def test_key_sort_by_code_point(self):
        # U+FF21 sorts before U+1F600 by code point, but after it by UTF-16 code unit.
        self.assertEqual(ol.canonical_json({"\U0001F600": 1, "\uFF21": 2}), '{"\uFF21":2,"\U0001F600":1}')

    @unittest.skipUnless(SEED2.is_dir(), "sha256-compliance-receipts not beside this repo")
    def test_matches_seed2_canonical_json(self):
        sys.path.insert(0, str(SEED2 / "cli"))
        import receipts  # noqa: E402

        samples = [
            {"b": [1, {"z": None, "a": True}], "a": "café 😀"},
            {"\U0001F600": "x", "\uFF21": "y", "A": 2.0},
            load(VECTORS / "valid-chain.json"),
        ]
        for sample in samples:
            sample = receipts.normalize_numbers(sample)
            self.assertEqual(ol.canonical_json(sample), receipts.canonical_json(sample))
            self.assertEqual(ol.sha256_hex(ol.canonical_json(sample)), receipts.sha256_hex(receipts.canonical_json(sample)))


class LoggerTests(unittest.TestCase):
    def test_build_and_verify(self):
        log = make_log([BASE, dict(BASE, human_action="override", override_reason="missing exhibit")])
        report = ol.verify_document(log)
        self.assertTrue(report["ok"], report["errors"])
        self.assertEqual(log["records"][0]["prev_hash"], "0" * 64)
        self.assertEqual(log["records"][1]["prev_hash"], log["records"][0]["record_hash"])
        self.assertEqual(log["head_hash"], log["records"][1]["record_hash"])

    def test_record_id_is_derived(self):
        r = ol.build_record(BASE, ol.GENESIS_PREV_HASH)
        self.assertTrue(r["record_id"].startswith("ovr_"))
        self.assertEqual(len(r["record_id"]), 28)

    def test_reason_required_for_override_and_halt(self):
        for action in ("override", "halt"):
            with self.assertRaises(ol.OverrideLogError):
                ol.build_record(dict(BASE, human_action=action), ol.GENESIS_PREV_HASH)

    def test_escalation_target_required(self):
        with self.assertRaises(ol.OverrideLogError):
            ol.build_record(dict(BASE, human_action="escalate"), ol.GENESIS_PREV_HASH)
        r = ol.build_record(dict(BASE, human_action="escalate", escalation_to="review lead"), ol.GENESIS_PREV_HASH)
        self.assertEqual(r["escalation_to"], "review lead")

    def test_agent_id_required_for_agent_and_shared(self):
        with self.assertRaises(ol.OverrideLogError):
            ol.build_record(dict(BASE, agent_id=None), ol.GENESIS_PREV_HASH)
        r = ol.build_record(dict(BASE, owner="human", agent_id=None), ol.GENESIS_PREV_HASH)
        self.assertIsNone(r["agent_id"])

    def test_reviewer_role_required(self):
        with self.assertRaises(ol.OverrideLogError):
            ol.build_record(dict(BASE, reviewer_role=None), ol.GENESIS_PREV_HASH)

    def test_bad_timestamp_rejected(self):
        for ts in ("2026-12-26 17:00:00", "2026-02-30T00:00:00Z", "2026-12-26T17:00:00+00:00"):
            with self.assertRaises(ol.OverrideLogError):
                ol.build_record(dict(BASE, timestamp=ts), ol.GENESIS_PREV_HASH)

    def test_surveillance_field_rejected_by_logger(self):
        with self.assertRaises(ol.OverrideLogError):
            ol.build_record(dict(BASE, mouse_moves=10), ol.GENESIS_PREV_HASH)


class VerifierTests(unittest.TestCase):
    def test_vectors(self):
        for name, expect in EXPECT.items():
            report = ol.verify_document(load(VECTORS / name))
            self.assertEqual(report["ok"], expect, (name, report["errors"]))

    def test_surveillance_named_in_errors(self):
        report = ol.verify_document(load(VECTORS / "forbidden-surveillance-field.json"))
        self.assertTrue(any("surveillance" in e for e in report["errors"]))

    def test_truncation_detected_with_expected_head(self):
        log = load(VECTORS / "valid-chain.json")
        head = log["head_hash"]
        count = log["record_count"]
        log["records"].pop()
        log["record_count"] = len(log["records"])
        log["head_hash"] = log["records"][-1]["record_hash"]
        self.assertTrue(ol.verify_document(log)["ok"])
        self.assertFalse(ol.verify_document(log, expect_head=head)["ok"])
        self.assertFalse(ol.verify_document(log, expect_count=count)["ok"])

    def test_tenant_chains(self):
        log = make_log([BASE, dict(BASE, human_action="halt", override_reason="stop")], tenant="tenant-a")
        self.assertTrue(ol.verify_document(log)["ok"], ol.verify_document(log)["errors"])
        spliced = copy.deepcopy(log)
        spliced["records"][1]["tenant_id"] = "tenant-b"
        spliced["records"][1]["record_hash"] = ol.record_digest(spliced["records"][1])
        spliced["head_hash"] = spliced["records"][1]["record_hash"]
        report = ol.verify_document(spliced)
        self.assertFalse(report["ok"])
        self.assertTrue(any("cross-tenant" in e for e in report["errors"]))
        mixed = copy.deepcopy(log)
        del mixed["records"][1]["tenant_id"]
        mixed["records"][1]["record_hash"] = ol.record_digest(mixed["records"][1])
        mixed["head_hash"] = mixed["records"][1]["record_hash"]
        self.assertFalse(ol.verify_document(mixed)["ok"])

    def test_duplicate_record_id(self):
        log = make_log([BASE, BASE])
        log["records"][1]["record_id"] = log["records"][0]["record_id"]
        log["records"][1]["record_hash"] = ol.record_digest(log["records"][1])
        log["head_hash"] = log["records"][1]["record_hash"]
        self.assertFalse(ol.verify_document(log)["ok"])

    def test_lone_later_record_needs_full_log(self):
        log = load(VECTORS / "valid-chain.json")
        self.assertFalse(ol.verify_document(log["records"][2])["ok"])
        self.assertTrue(ol.verify_document(log["records"])["ok"])

    def test_decision_map_check(self):
        dmap = load(ROOT / "examples" / "decision-map-example.json")
        log = load(VECTORS / "valid-chain.json")
        self.assertTrue(ol.verify_document(log, dmap)["ok"])
        wrong = copy.deepcopy(log)
        wrong["records"][0]["owner"] = "human"
        rechain(wrong)
        report = ol.verify_document(wrong, dmap)
        self.assertFalse(report["ok"])
        self.assertTrue(any("decision map owner" in e for e in report["errors"]))
        unknown = copy.deepcopy(log)
        unknown["records"][0]["decision_point"] = "not.in.map"
        rechain(unknown)
        self.assertFalse(ol.verify_document(unknown, dmap)["ok"])


class DecisionMapTests(unittest.TestCase):
    def test_example_valid(self):
        self.assertEqual(ol.validate_decision_map(load(ROOT / "examples" / "decision-map-example.json")), [])

    def test_duplicate_and_missing_escalation(self):
        dmap = load(ROOT / "examples" / "decision-map-example.json")
        dmap["decision_points"].append(dict(dmap["decision_points"][0]))
        self.assertTrue(any("more than once" in e for e in ol.validate_decision_map(dmap)))
        dmap = load(ROOT / "examples" / "decision-map-example.json")
        del dmap["decision_points"][2]["escalation_to"]
        self.assertTrue(any("escalation_to" in e for e in ol.validate_decision_map(dmap)))

    def test_surveillance_field_rejected(self):
        dmap = load(ROOT / "examples" / "decision-map-example.json")
        dmap["decision_points"][0]["webcam_enabled"] = True
        self.assertTrue(any("surveillance" in e for e in ol.validate_decision_map(dmap)))


class SchemaTests(unittest.TestCase):
    def setUp(self):
        self.reg = schema_registry()

    def test_schemas_declare_draft_2020_12(self):
        for name in ("override-record.schema.json", "override-log.schema.json", "decision-map.schema.json"):
            self.assertEqual(self.reg[name]["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertIs(self.reg["override-record.schema.json"]["additionalProperties"], False)
        self.assertIs(self.reg["decision-map.schema.json"]["additionalProperties"], False)

    def test_builtin_schema_expectations(self):
        checker = SchemaCheck(self.reg["override-log.schema.json"], self.reg)
        expect_valid = {
            "valid-chain.json": True,
            "tampered-field.json": True,
            "deleted-record.json": True,
            "reordered-chain.json": True,
            "invalid-schema.json": False,
            "forbidden-surveillance-field.json": False,
        }
        for name, ok in expect_valid.items():
            self.assertEqual(not checker.errors(load(VECTORS / name)), ok, name)
        mcheck = SchemaCheck(self.reg["decision-map.schema.json"], self.reg)
        self.assertEqual(mcheck.errors(load(ROOT / "examples" / "decision-map-example.json")), [])

    def test_jsonschema_library_when_installed(self):
        try:
            from jsonschema import Draft202012Validator
            from referencing import Registry, Resource
        except ImportError:
            self.skipTest("jsonschema not installed")
        docs = [self.reg[n] for n in ("override-record.schema.json", "override-log.schema.json", "decision-map.schema.json")]
        for d in docs:
            Draft202012Validator.check_schema(d)
        registry = Registry().with_resources(
            [(d["$id"], Resource.from_contents(d)) for d in docs]
            + [(n, Resource.from_contents(self.reg[n])) for n in ("override-record.schema.json",)]
        )
        vl = Draft202012Validator(self.reg["override-log.schema.json"], registry=registry)
        self.assertEqual(list(vl.iter_errors(load(VECTORS / "valid-chain.json"))), [])
        self.assertTrue(list(vl.iter_errors(load(VECTORS / "invalid-schema.json"))))
        self.assertTrue(list(vl.iter_errors(load(VECTORS / "forbidden-surveillance-field.json"))))
        vm = Draft202012Validator(self.reg["decision-map.schema.json"], registry=registry)
        self.assertEqual(list(vm.iter_errors(load(ROOT / "examples" / "decision-map-example.json"))), [])
        tenant_log = make_log([BASE], tenant="tenant-a")
        self.assertEqual(list(vl.iter_errors(tenant_log)), [])


class CliTests(unittest.TestCase):
    def test_quickstart_python_and_node(self):
        for tool in ([sys.executable, str(PY)], ["node", str(NODE)]):
            with tempfile.TemporaryDirectory() as tmp:
                out = str(Path(tmp) / "override-log.json")
                r = run(tool + ["log", "--decision-point", "intake.release", "--owner", "shared", "--agent-id", "agent-intake-1",
                                "--proposed-action", "release the review summary", "--human-action", "approve",
                                "--reviewer-role", "human reviewer", "--timestamp", "2026-12-26T17:00:00Z", "--out", out])
                self.assertEqual(r.returncode, 0, r.stderr)
                r = run(tool + ["append", "--log", out, "--decision-point", "intake.release", "--owner", "shared",
                                "--agent-id", "agent-intake-1", "--proposed-action", "release the review summary",
                                "--human-action", "override", "--override-reason", "missing exhibit",
                                "--reviewer-role", "human reviewer", "--timestamp", "2026-12-26T17:05:00Z"])
                self.assertEqual(r.returncode, 0, r.stderr)
                r = run(tool + ["verify", out])
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertTrue(r.stdout.startswith("PASS"))

    def test_verify_exit_codes(self):
        for tool in ([sys.executable, str(PY)], ["node", str(NODE)]):
            self.assertEqual(run(tool + ["verify", str(VECTORS / "valid-chain.json")]).returncode, 0)
            self.assertEqual(run(tool + ["verify", str(VECTORS / "tampered-field.json")]).returncode, 1)
            self.assertEqual(run(tool + ["verify", str(VECTORS / "missing.json")]).returncode, 2)
            self.assertEqual(run(tool + ["verify-vectors"]).returncode, 0)
            self.assertEqual(run(tool + ["validate-map", "examples/decision-map-example.json"]).returncode, 0)

    def test_append_refuses_broken_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text((VECTORS / "tampered-field.json").read_text(encoding="utf-8"), encoding="utf-8")
            r = run([sys.executable, str(PY), "append", "--log", str(bad), "--decision-point", "intake.release",
                     "--owner", "shared", "--agent-id", "a", "--proposed-action", "x", "--human-action", "approve",
                     "--reviewer-role", "human reviewer"])
            self.assertEqual(r.returncode, 1)

    def test_log_with_map(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = str(Path(tmp) / "override-log.json")
            r = run([sys.executable, str(PY), "log", "--map", "examples/decision-map-example.json", "--decision-point",
                     "intake.release", "--owner", "human", "--proposed-action", "x", "--human-action", "approve",
                     "--reviewer-role", "human reviewer", "--out", out])
            self.assertEqual(r.returncode, 2)
            self.assertIn("decision map owner", r.stderr)

    @unittest.skipUnless(SEED2.is_dir(), "sha256-compliance-receipts not beside this repo")
    def test_export_receipts_verifies_with_seed2(self):
        with tempfile.TemporaryDirectory() as tmp:
            for tool, name in (([sys.executable, str(PY)], "py.json"), (["node", str(NODE)], "node.json")):
                out = str(Path(tmp) / name)
                r = run(tool + ["export-receipts", "--log", str(VECTORS / "valid-chain.json"), "--out", out])
                self.assertEqual(r.returncode, 0, r.stderr)
                for verifier in ([sys.executable, str(SEED2 / "cli" / "receipts.py")], ["node", str(SEED2 / "cli" / "receipts.mjs")]):
                    v = run(verifier + ["verify", out])
                    self.assertEqual(v.returncode, 0, v.stdout + v.stderr)
            self.assertEqual((Path(tmp) / "py.json").read_bytes(), (Path(tmp) / "node.json").read_bytes())


class ReadmeTests(unittest.TestCase):
    def test_readme_quickstart_runs_verbatim(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        block = re.search(r"## 30-second quickstart.*?\x60\x60\x60bash\n(.*?)\x60\x60\x60", readme, re.S).group(1)
        r = subprocess.run(["bash", "-c", block], cwd=ROOT, text=True, capture_output=True)
        try:
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("PASS", r.stdout)
        finally:
            for f in ("override-log.json", "receipts-export.json"):
                if (ROOT / f).exists():
                    (ROOT / f).unlink()


if __name__ == "__main__":
    unittest.main()
