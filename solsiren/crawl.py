"""Enumerate advisory codes year by year: `python -m solsiren.crawl 2026 [2025 ...]`.

Codes are sequential within a kind and year, so the crawler walks NNNN upward
and stops after a run of missing codes. The year list page only shows its
newest entries, which is enough to check the walk did not stop early.
"""

import logging
import re
import sys
import urllib.request
from pathlib import Path

from solsiren.fetch import BASE_URL, TIMEOUT_S, USER_AGENT, Fetcher

log = logging.getLogger(__name__)

STOP_AFTER_MISSING = 10
MAX_CODES_PER_YEAR = 9999
LIST_PAGE_IDS = {"CIVN": "VLNLIST02", "CIAD": "PUBADVLIST02"}


def newest_listed(kind: str, year: int) -> str | None:
    url = f"{BASE_URL}?pageid={LIST_PAGE_IDS[kind]}&year={year}"
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=TIMEOUT_S) as response:
        page = response.read(2_000_000).decode("utf-8", errors="replace")
    codes = re.findall(rf"{kind}-{year}-\d{{4}}", page)
    return max(codes) if codes else None


def walk_year(fetcher: Fetcher, kind: str, year: int) -> list[str]:
    found: list[str] = []
    missing_run = 0
    for number in range(1, MAX_CODES_PER_YEAR + 1):
        code = f"{kind}-{year}-{number:04d}"
        if fetcher.get(code).exists:
            found.append(code)
            missing_run = 0
        else:
            missing_run += 1
            if missing_run >= STOP_AFTER_MISSING:
                break
    return found


def main(years: list[int], snapshot_dir: Path) -> int:
    fetcher = Fetcher(snapshot_dir)
    mismatches = 0
    for year in years:
        for kind in LIST_PAGE_IDS:
            found = walk_year(fetcher, kind, year)
            listed = newest_listed(kind, year)
            walked = found[-1] if found else None
            ok = walked == listed
            mismatches += not ok
            print(f"{kind} {year}: {len(found)} codes, walked to {walked}, list shows {listed}"
                  f"{'' if ok else '  MISMATCH'}", flush=True)
    return 1 if mismatches else 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.WARNING)
    sys.exit(main([int(arg) for arg in sys.argv[1:]], Path("snapshots")))
