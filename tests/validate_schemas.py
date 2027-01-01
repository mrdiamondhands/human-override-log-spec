#!/usr/bin/env python3
"""Validate schemas, examples, and vectors against JSON Schema Draft 2020-12.

Uses the jsonschema library when it is installed. Without it, falls back to the
small Draft 2020-12 subset checker in tests/test_override_log.py, which covers
every keyword the published schemas use.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

SCHEMA_EXPECT = {
    "valid-chain.json": True,
    "tampered-field.json": True,
    "deleted-record.json": True,
    "reordered-chain.json": True,
    "invalid-schema.json": False,
    "forbidden-surveillance-field.json": False,
}


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main() -> int:
    schemas = {p.name: load(p) for p in sorted((ROOT / "schemas").glob("*.schema.json"))}
    results = []
    try:
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource

        from importlib.metadata import version
        engine = "jsonschema " + version("jsonschema")
        for s in schemas.values():
            Draft202012Validator.check_schema(s)
        registry = Registry().with_resources(
            [(s["$id"], Resource.from_contents(s)) for s in schemas.values()]
            + [(n, Resource.from_contents(s)) for n, s in schemas.items()]
        )
        log_v = Draft202012Validator(schemas["override-log.schema.json"], registry=registry)
        rec_v = Draft202012Validator(schemas["override-record.schema.json"], registry=registry)
        map_v = Draft202012Validator(schemas["decision-map.schema.json"], registry=registry)

        def log_ok(doc):
            return not list(log_v.iter_errors(doc))

        def rec_ok(doc):
            return not list(rec_v.iter_errors(doc))

        def map_ok(doc):
            return not list(map_v.iter_errors(doc))
    except ImportError:
        from test_override_log import SchemaCheck, schema_registry

        engine = "built-in subset checker (jsonschema not installed)"
        reg = schema_registry()
        log_c = SchemaCheck(reg["override-log.schema.json"], reg)
        rec_c = SchemaCheck(reg["override-record.schema.json"], reg)
        map_c = SchemaCheck(reg["decision-map.schema.json"], reg)
        def log_ok(doc):
            return not log_c.errors(doc)

        def rec_ok(doc):
            return not rec_c.errors(doc)

        def map_ok(doc):
            return not map_c.errors(doc)

    print("engine: " + engine)
    for name in schemas:
        results.append((f"schemas/{name} declares Draft 2020-12",
                        schemas[name].get("$schema") == "https://json-schema.org/draft/2020-12/schema"))
    for name, expect in SCHEMA_EXPECT.items():
        doc = load(ROOT / "vectors" / name)
        results.append((f"vectors/{name} schema-valid={expect}", log_ok(doc) == expect))
        for i, rec in enumerate(doc["records"]):
            if name in ("invalid-schema.json", "forbidden-surveillance-field.json") and i == len(doc["records"]) - 1:
                results.append((f"vectors/{name} record {i} schema-invalid", not rec_ok(rec)))
            else:
                results.append((f"vectors/{name} record {i} schema-valid", rec_ok(rec)))
    results.append(("examples/decision-map-example.json schema-valid",
                    map_ok(load(ROOT / "examples" / "decision-map-example.json"))))

    failures = 0
    for name, ok in results:
        print(("OK   " if ok else "FAIL ") + name)
        failures += 0 if ok else 1
    print(f"schema validation: {len(results) - failures}/{len(results)} checks passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
