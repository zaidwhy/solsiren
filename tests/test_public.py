import pytest

from solsiren.public import ADVISORY_FIELDS, strip

FULL = {
    "schema_version": 1,
    "code": "CIVN-2026-0510",
    "kind": "CIVN",
    "title": "Multiple Vulnerabilities in PHP",
    "issue_date": "2026-10-20",
    "severity": "HIGH",
    "affected": ["PHP versions prior to 8.2.35"],
    "cve_ids": ["CVE-2026-109618"],
    "cwe_ids": [],
    "reference_urls": ["https://www.php.net/ChangeLog-8.php"],
    "source_url": "https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES01&VLCODE=CIVN-2026-0510",
    "source_sha256": "0" * 64,
}


def test_public_record_holds_only_codes_dates_cves_and_link():
    public = strip(FULL, ADVISORY_FIELDS)
    assert set(public) == {"code", "kind", "issue_date", "cve_ids", "source_url"}
    assert public["cve_ids"] == ["CVE-2026-109618"]


def test_record_missing_a_public_field_is_refused():
    broken = {k: v for k, v in FULL.items() if k != "issue_date"}
    with pytest.raises(ValueError, match="CIVN-2026-0510 lacks \\['issue_date'\\]"):
        strip(broken, ADVISORY_FIELDS)
