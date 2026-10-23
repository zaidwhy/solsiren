"""Join advisories to CISA KEV and measure the warning-to-exploitation lag.

`python -m solsiren.kev data/advisories.jsonl cache/kev.json data`

lag_days = KEV dateAdded - CERT-In issue_date. Positive means CERT-In warned
before CISA confirmed exploitation. KEV launched on 2021-11-03 with a backfill
of hundreds of old CVEs, so only advisories issued on or after the launch are
counted in the summary; older pairs would measure the backfill, not a lag.
"""

import json
import statistics
import sys
from datetime import date
from pathlib import Path

KEV_LAUNCH = date(2021, 11, 3)
MAX_KEV_BYTES = 50_000_000


def load_kev(path: Path) -> dict[str, date]:
    if path.stat().st_size > MAX_KEV_BYTES:
        raise ValueError(f"{path} is over the {MAX_KEV_BYTES} byte KEV limit")
    catalogue = json.loads(path.read_text(encoding="utf-8"))
    return {entry["cveID"]: date.fromisoformat(entry["dateAdded"]) for entry in catalogue["vulnerabilities"]}


def lag_pairs(advisories: list[dict], kev_added: dict[str, date]) -> list[dict]:
    """One pair per CVE: its earliest CERT-In advisory against its KEV listing."""
    earliest: dict[str, dict] = {}
    for advisory in advisories:
        for cve in advisory["cve_ids"]:
            if cve in kev_added and (cve not in earliest or advisory["issue_date"] < earliest[cve]["issue_date"]):
                earliest[cve] = advisory
    pairs = []
    for cve, advisory in sorted(earliest.items()):
        warned = date.fromisoformat(advisory["issue_date"])
        pairs.append({
            "cve_id": cve,
            "certin_code": advisory["code"],
            "certin_issue_date": warned.isoformat(),
            "kev_date_added": kev_added[cve].isoformat(),
            "lag_days": (kev_added[cve] - warned).days,
            "in_window": warned >= KEV_LAUNCH,
        })
    return pairs


def summarise(pairs: list[dict]) -> dict:
    lags = [pair["lag_days"] for pair in pairs if pair["in_window"]]
    if not lags:
        return {"pairs_in_window": 0}
    return {
        "pairs_in_window": len(lags),
        "certin_first": sum(lag > 0 for lag in lags),
        "same_day": sum(lag == 0 for lag in lags),
        "kev_first": sum(lag < 0 for lag in lags),
        "median_lag_days": statistics.median(lags),
    }


def main(advisories_path: Path, kev_path: Path, out_dir: Path) -> int:
    advisories = [json.loads(line) for line in advisories_path.read_text(encoding="utf-8").splitlines() if line]
    pairs = lag_pairs(advisories, load_kev(kev_path))
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "kev_lag.jsonl").open("w", encoding="utf-8", newline="\n") as out:
        for pair in pairs:
            out.write(json.dumps(pair) + "\n")
    print(json.dumps({"advisories": len(advisories), "pairs_total": len(pairs), **summarise(pairs)}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3] if len(sys.argv) > 3 else "data")))
