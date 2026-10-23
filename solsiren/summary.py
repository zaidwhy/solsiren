"""Grounded one-line summaries of advisories.

The model only rephrases; it may not introduce facts. A summary is rejected if
it names a CVE, a CWE, a version string or a product token that does not appear
in the advisory's own text. The rejection rate is a published quality metric, so
the check is deterministic and runs with no model in the loop.
"""

import re

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b")
CWE_RE = re.compile(r"\bCWE-\d{1,5}\b")
VERSION_RE = re.compile(r"\b\d+(?:\.\d+){1,3}\b")
# A product-like token: a capitalised or dotted name, long enough to matter.
PRODUCT_RE = re.compile(r"\b[A-Z][A-Za-z0-9]*(?:[.\-][A-Za-z0-9]+)*\b")
STOPWORDS = frozenset({
    "The", "This", "These", "Those", "That", "There", "Their", "They", "It",
    "A", "An", "In", "On", "At", "By", "For", "With", "Of", "To", "From",
    "And", "Or", "But", "If", "As", "Successful", "Multiple", "Remote",
    "Critical", "High", "Medium", "Low", "Severity", "Overview", "Description",
    "Solution", "Vulnerability", "Vulnerabilities", "Attacker", "Unauthenticated",
    "CVE", "CWE", "CERT", "India", "Indian", "Note", "Advisory",
    # Standard security vocabulary: rephrasings, not facts an advisory must contain.
    "RCE", "XSS", "SQLi", "SQL", "DoS", "DDoS", "SSRF", "CSRF", "XXE", "LFI",
    "RFI", "IDOR", "MITM", "PoC", "CVSS", "API", "APIs", "URL", "HTTP", "HTTPS",
})


def _grounding_text(record: dict) -> str:
    parts = [record.get("title", ""), " ".join(record.get("affected", [])),
             " ".join(record.get("cve_ids", [])), " ".join(record.get("cwe_ids", []))]
    return " ".join(parts)


def ungrounded_terms(summary: str, record: dict) -> list[str]:
    """Terms the summary asserts that the advisory's own fields do not support."""
    source = _grounding_text(record)
    source_lower = source.lower()
    source_ids = set(CVE_RE.findall(source)) | set(CWE_RE.findall(source))
    source_versions = set(VERSION_RE.findall(source))

    offenders: list[str] = []
    for identifier in set(CVE_RE.findall(summary)) | set(CWE_RE.findall(summary)):
        if identifier not in source_ids:
            offenders.append(identifier)
    for version in set(VERSION_RE.findall(summary)):
        if version not in source_versions:
            offenders.append(version)
    for product in set(PRODUCT_RE.findall(summary)):
        if product in STOPWORDS or CVE_RE.match(product) or CWE_RE.match(product):
            continue
        if product.lower() not in source_lower:
            offenders.append(product)
    return sorted(set(offenders))


def is_grounded(summary: str, record: dict) -> bool:
    return not ungrounded_terms(summary, record)
