import pytest

from solsiren.fetch import advisory_url
from solsiren.parse import ParseError, parse_advisory

# Mirrors CERT-In markup, including its quirks: runs of spaces and non-breaking
# spaces in the date, ids inside the "CVE Name" header, a mislinked CWE.
NOTE = """
<table><tr><td vAlign=top align=left>
<SPAN class ="ContentTD; subhead">CERT-In Vulnerability Note
CIVN-2026-0521</SPAN><br>
<SPAN class = contentTD><b>Directory Traversal Vulnerability in FortiSIEM</b></SPAN>
<P style class= "contentTD; red">Original Issue Date:\xa0October   23, 2026<BR><BR>
<SPAN style class= "contentTD; severity">Severity Rating: Critical</SPAN></P>
<P style class="contentTD; verblue">Software Affected </P>
<span><UL><LI>Fortinet FortiSIEM versions prior to 7.5.1<LI>FortiSIEM 7.4</UL></span>
<P style class="contentTD; verblue">Overview </P>
<span>An unauthenticated remote attacker could execute code.</span>
<P style class="contentTD; verblue"></P>
<span>Continued overview text.</span>
<P style class = "contentTD; verblue">Solution</P>
<span>Upgrade. <a href='https://fortiguard.fortinet.com/psirt/FG-IR-26-180'>https://fortiguard.fortinet.com/psirt/FG-IR-26-180</a></span>
<P style class="contentTD; verblue">References</P>
<span><a href='https://example.org/advisory'>Vendor advisory</a></span>
<P style class="contentTD; verblue">CVE Name <a href='https://www.cve.org/x'>CVE-2026-106173</a> CAN-2005-1206</P>
<P style class="contentTD; verblue">CWE Name <a href='http://cwe.mitre.org/data/definitions/264.html'>CWE-399</a></P>
<P style class="contentTD; verblue">Disclaimer</P>
<span>Boilerplate that must not become a section.</span>
</td></tr></table>
"""


def test_header_fields():
    record = parse_advisory("CIVN-2026-0521", NOTE)
    assert record["kind"] == "CIVN"
    assert record["title"] == "Directory Traversal Vulnerability in FortiSIEM"
    assert record["issue_date"] == "2026-10-23"
    assert record["severity"] == "CRITICAL"


def test_sections_and_lists():
    record = parse_advisory("CIVN-2026-0521", NOTE)
    assert record["affected"] == ["Fortinet FortiSIEM versions prior to 7.5.1", "FortiSIEM 7.4"]
    assert "Disclaimer" not in record["sections"]
    assert record["sections"]["Overview"].endswith("Continued overview text.")
    assert record["reference_urls"] == ["https://example.org/advisory"]


def test_ids_use_visible_text_and_normalise_can():
    record = parse_advisory("CIVN-2026-0521", NOTE)
    assert record["cve_ids"] == ["CVE-2005-1206", "CVE-2026-106173"]
    assert record["cwe_ids"] == ["CWE-399"]


def test_page_without_the_code_is_refused():
    with pytest.raises(ParseError, match="CIVN-2026-0522"):
        parse_advisory("CIVN-2026-0522", NOTE)


def test_malformed_code_is_refused_before_any_request():
    with pytest.raises(ValueError, match="CIVN-2026-0001"):
        advisory_url("CIVN-26-1")
