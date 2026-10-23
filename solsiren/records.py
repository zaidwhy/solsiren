"""Build data/advisories.jsonl from snapshots: `python -m solsiren.records snapshots data`.

Records hold facts only. Section prose stays out of the published file; the
source URL and the page hash let anyone check a record against CERT-In.
"""

import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

from jsonschema import Draft202012Validator

from solsiren.fetch import NOT_AVAILABLE_MARKER, advisory_url
from solsiren.parse import ParseError, parse_advisory

SCHEMA_VERSION = 1

RECORD_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["schema_version", "code", "kind", "title", "issue_date", "severity", "affected",
                 "cve_ids", "cwe_ids", "reference_urls", "source_url", "source_sha256"],
    "properties": {
        "schema_version": {"const": SCHEMA_VERSION},
        "code": {"type": "string", "pattern": r"^(CIVN|CIAD)-\d{4}-\d{4}$"},
        "kind": {"enum": ["CIVN", "CIAD"]},
        "title": {"type": "string", "minLength": 1, "maxLength": 500},
        "issue_date": {"type": "string", "format": "date", "pattern": r"^\d{4}-\d{2}-\d{2}$"},
        "severity": {"enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL", None]},
        "affected": {"type": "array", "items": {"type": "string", "maxLength": 1000}, "maxItems": 500},
        "cve_ids": {"type": "array", "items": {"type": "string", "pattern": r"^CVE-\d{4}-\d{4,7}$"}},
        "cwe_ids": {"type": "array", "items": {"type": "string", "pattern": r"^CWE-\d{1,5}$"}},
        "reference_urls": {"type": "array", "items": {"type": "string", "pattern": r"^https?://"}},
        "source_url": {"type": "string"},
        "source_sha256": {"type": "string", "pattern": r"^[0-9a-f]{64}$"},
    },
}


def build_record(code: str, html: str) -> dict:
    parsed = parse_advisory(code, html)
    parsed.pop("sections")
    return {
        "schema_version": SCHEMA_VERSION,
        **parsed,
        "source_url": advisory_url(code),
        "source_sha256": hashlib.sha256(html.encode("utf-8")).hexdigest(),
    }


def main(snapshot_dir: Path, out_dir: Path) -> int:
    validator = Draft202012Validator(RECORD_SCHEMA)
    records, problems = [], []
    for path in sorted(snapshot_dir.glob("*.html")):
        html = path.read_text(encoding="utf-8")
        if NOT_AVAILABLE_MARKER in html:
            continue
        try:
            record = build_record(path.stem, html)
        except ParseError as error:
            problems.append(str(error))
            continue
        errors = [f"{path.stem}: {'/'.join(map(str, e.path))} {e.message}" for e in validator.iter_errors(record)]
        if errors:
            problems.extend(errors)
            continue
        records.append(record)

    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "advisories.jsonl").open("w", encoding="utf-8", newline="\n") as out:
        for record in records:
            out.write(json.dumps(record, ensure_ascii=False) + "\n")

    per_year = Counter((r["kind"], r["issue_date"][:4]) for r in records)
    print(f"wrote {len(records)} records, rejected {len(problems)}")
    for (kind, year), count in sorted(per_year.items()):
        print(f"  {kind} {year}: {count}")
    for problem in problems:
        print(f"  REJECT {problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1] if len(sys.argv) > 1 else "snapshots"),
                  Path(sys.argv[2] if len(sys.argv) > 2 else "data")))
