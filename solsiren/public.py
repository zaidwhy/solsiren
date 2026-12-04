"""Writes the public export: CERT-In gave no answer to three permission emails (23 Oct, 30 Oct, 14 Nov 2026),
and the last one said that silence by 30 Nov means publishing only advisory codes, dates, CVE ids and links.
Titles, severity, affected products, CWE ids, reference links and summaries stay local.

    python -m solsiren.public data/advisories.jsonl data/kev_lag.jsonl public
"""

import json
import sys
from pathlib import Path

ADVISORY_FIELDS = ("code", "kind", "issue_date", "cve_ids", "source_url")
KEV_LAG_FIELDS = ("cve_id", "certin_code", "certin_issue_date", "kev_date_added", "lag_days", "in_window")


def strip(record: dict, fields: tuple[str, ...]) -> dict:
    missing = [name for name in fields if name not in record]
    if missing:
        raise ValueError(f"record {record.get('code') or record.get('cve_id')} lacks {missing}")
    return {name: record[name] for name in fields}


def write_jsonl(path: Path, records: list[dict]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as out:
        for record in records:
            out.write(json.dumps(record) + "\n")


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def main(advisories_path: Path, kev_lag_path: Path, out_dir: Path) -> int:
    advisories = sorted((strip(r, ADVISORY_FIELDS) for r in read_jsonl(advisories_path)), key=lambda r: r["code"])
    lags = sorted((strip(r, KEV_LAG_FIELDS) for r in read_jsonl(kev_lag_path)), key=lambda r: r["cve_id"])
    out_dir.mkdir(parents=True, exist_ok=True)
    write_jsonl(out_dir / "advisories.jsonl", advisories)
    write_jsonl(out_dir / "kev_lag.jsonl", lags)
    print(json.dumps({"advisories": len(advisories), "kev_lag_pairs": len(lags)}))
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3] if len(sys.argv) > 3 else "public")))
