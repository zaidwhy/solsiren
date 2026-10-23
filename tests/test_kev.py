from datetime import date

from solsiren.kev import lag_pairs, summarise

KEV = {"CVE-2024-0001": date(2024, 3, 11), "CVE-2024-0002": date(2024, 1, 5), "CVE-2019-0708": date(2021, 11, 3)}
ADVISORIES = [
    {"code": "CIVN-2024-0002", "issue_date": "2024-03-01", "cve_ids": ["CVE-2024-0001"]},
    {"code": "CIVN-2024-0001", "issue_date": "2024-02-20", "cve_ids": ["CVE-2024-0001", "CVE-2024-0002"]},
    {"code": "CIVN-2019-0100", "issue_date": "2019-05-15", "cve_ids": ["CVE-2019-0708"]},
    {"code": "CIVN-2024-0003", "issue_date": "2024-04-01", "cve_ids": ["CVE-2024-9999"]},
]


def test_earliest_advisory_wins_and_sign_means_who_was_first():
    pairs = {pair["cve_id"]: pair for pair in lag_pairs(ADVISORIES, KEV)}
    assert pairs["CVE-2024-0001"]["certin_code"] == "CIVN-2024-0001"
    assert pairs["CVE-2024-0001"]["lag_days"] == 20
    assert pairs["CVE-2024-0002"]["lag_days"] == -46
    assert "CVE-2024-9999" not in pairs


def test_kev_launch_backfill_is_excluded_from_summary():
    summary = summarise(lag_pairs(ADVISORIES, KEV))
    assert summary["pairs_in_window"] == 2
    assert (summary["certin_first"], summary["kev_first"]) == (1, 1)
