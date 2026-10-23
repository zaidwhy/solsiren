"""Field coverage report over a directory of snapshots: `python -m solsiren.coverage snapshots`.

Run it after any parser change; a field whose coverage drops is a layout the
parser no longer understands.
"""

import sys
from collections import Counter
from pathlib import Path

from solsiren.fetch import NOT_AVAILABLE_MARKER
from solsiren.parse import ParseError, parse_advisory

FIELDS = ("title", "severity", "affected", "cve_ids", "cwe_ids", "reference_urls")


def main(snapshot_dir: Path) -> int:
    filled: Counter[str] = Counter()
    failures: list[str] = []
    parsed = 0
    for path in sorted(snapshot_dir.glob("*.html")):
        html = path.read_text(encoding="utf-8")
        if NOT_AVAILABLE_MARKER in html:
            continue
        try:
            record = parse_advisory(path.stem, html)
        except ParseError as error:
            failures.append(str(error))
            continue
        parsed += 1
        filled.update(field for field in FIELDS if record[field])
        print(f"{record['code']}  {record['issue_date']}  {record['severity'] or '-':8}  "
              f"affected={len(record['affected']):<3} cves={len(record['cve_ids']):<3} "
              f"refs={len(record['reference_urls']):<3} {record['title'][:50]}")

    print(f"\nparsed {parsed}, failed {len(failures)}")
    for field in FIELDS:
        print(f"  {field:15} {filled[field]}/{parsed}")
    for failure in failures:
        print(f"  FAIL {failure}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1] if len(sys.argv) > 1 else "snapshots")))
