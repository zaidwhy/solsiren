from jsonschema import Draft202012Validator

from solsiren.records import RECORD_SCHEMA, build_record
from tests.test_parse import NOTE

validator = Draft202012Validator(RECORD_SCHEMA)


def test_record_is_facts_only_and_valid():
    record = build_record("CIVN-2026-0521", NOTE)
    assert "sections" not in record
    assert record["source_url"].endswith("VLCODE=CIVN-2026-0521")
    assert list(validator.iter_errors(record)) == []


def test_unknown_severity_is_rejected():
    record = build_record("CIVN-2026-0521", NOTE) | {"severity": "SEVERE"}
    assert [error.path[0] for error in validator.iter_errors(record)] == ["severity"]
