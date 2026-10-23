from solsiren.summary import is_grounded, ungrounded_terms

RECORD = {
    "title": "Directory Traversal Vulnerability in FortiSIEM",
    "affected": ["Fortinet FortiSIEM versions prior to 7.5.1"],
    "cve_ids": ["CVE-2026-106173"],
    "cwe_ids": [],
}


def test_faithful_summary_is_grounded():
    summary = "A directory traversal flaw in Fortinet FortiSIEM before 7.5.1, tracked as CVE-2026-106173."
    assert is_grounded(summary, RECORD)


def test_invented_cve_is_caught():
    summary = "FortiSIEM flaw, tracked as CVE-2026-999999."
    assert ungrounded_terms(summary, RECORD) == ["CVE-2026-999999"]


def test_invented_product_and_version_are_caught():
    summary = "Directory traversal in FortiManager before 7.6.0."
    assert ungrounded_terms(summary, RECORD) == ["7.6.0", "FortiManager"]


def test_common_words_do_not_trip_the_check():
    summary = "This Fortinet FortiSIEM vulnerability allows Remote code execution."
    # "Remote", "This" are stopwords; "Fortinet"/"FortiSIEM" are in source.
    assert is_grounded(summary, RECORD)


def test_security_acronyms_are_allowed_vocabulary():
    # Advisory says "remote code execution"; summarising it as "RCE" is not a new fact.
    summary = "A directory traversal in FortiSIEM enabling unauthenticated RCE."
    assert is_grounded(summary, RECORD)
