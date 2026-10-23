import json

from solsiren import summarize
from solsiren.summarize import grounded_summary, main

RECORD = {
    "code": "CIVN-2026-0521", "source_sha256": "a" * 64,
    "title": "Directory Traversal Vulnerability in FortiSIEM",
    "affected": ["Fortinet FortiSIEM versions prior to 7.5.1"],
    "severity": "CRITICAL", "cve_ids": ["CVE-2026-106173"], "cwe_ids": [],
}


def test_grounded_summary_accepts_a_faithful_first_try():
    calls = []
    def chat(prompt):
        calls.append(prompt)
        return "Directory traversal in Fortinet FortiSIEM before 7.5.1, tracked as CVE-2026-106173."
    assert grounded_summary(RECORD, chat) is not None
    assert len(calls) == 1  # no retry needed


def test_grounded_summary_retries_once_then_accepts():
    answers = iter([
        "Flaw in FortiManager, tracked as CVE-9999-9999.",   # invents product + CVE
        "Directory traversal in FortiSIEM before 7.5.1.",     # clean
    ])
    assert grounded_summary(RECORD, lambda p: next(answers)) is not None


def test_grounded_summary_gives_up_after_persistent_invention():
    assert grounded_summary(RECORD, lambda p: "Bug in FortiManager 9.9.9.") is None


def test_rejected_summary_counts_but_is_not_written(tmp_path):
    out = tmp_path / "data"
    adv = tmp_path / "advisories.jsonl"
    adv.write_text(json.dumps(RECORD) + "\n", encoding="utf-8")
    main(adv, out, chat_fn=lambda p: "Totally different ThreatActor XYZ 1.2.3.")
    assert json.loads(adv.read_text())  # advisory untouched
    assert (out / "summaries.jsonl").read_text() == ""  # nothing grounded, nothing written


def test_unchanged_advisory_is_not_resummarised(tmp_path, monkeypatch):
    out = tmp_path / "data"
    out.mkdir()
    (out / "summaries.jsonl").write_text(
        json.dumps({"code": RECORD["code"], "source_sha256": RECORD["source_sha256"],
                    "model": "x", "summary": "cached"}) + "\n", encoding="utf-8")
    adv = tmp_path / "advisories.jsonl"
    adv.write_text(json.dumps(RECORD) + "\n", encoding="utf-8")

    def fail(prompt):
        raise AssertionError("should not call the model for an unchanged advisory")
    main(adv, out, chat_fn=fail)
    assert json.loads((out / "summaries.jsonl").read_text().strip())["summary"] == "cached"


def test_budget_cap_stops_before_the_call(tmp_path, monkeypatch):
    monkeypatch.setattr(summarize, "CAP_USD", 0.0)
    out = tmp_path / "data"
    adv = tmp_path / "advisories.jsonl"
    adv.write_text(json.dumps(RECORD) + "\n", encoding="utf-8")

    def fail(prompt):
        raise AssertionError("budget should stop the run before any model call")
    main(adv, out, chat_fn=fail)
    assert (out / "summaries.jsonl").read_text() == ""
