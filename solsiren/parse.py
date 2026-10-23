"""Deterministic extraction of one CERT-In advisory page into a record.

Every CERT-In note since 2005 uses the same markup: a "subhead" span holding the
code, a bold title right after it, a "red" paragraph with the issue date and
severity, then sections whose headers carry the "verblue" class. Parsing keys on
those classes, not on position, because older pages add or drop sections.
"""

import re
from datetime import date, datetime

from bs4 import BeautifulSoup, Tag

SECTION_MARK = "\x00SECTION\x00"
BOILERPLATE_SECTIONS = {"Disclaimer", "Contact Information", "Postal address"}

CVE_PATTERN = re.compile(r"\b(?:CVE|CAN)-(\d{4})-(\d{4,7})\b")
CWE_PATTERN = re.compile(r"\bCWE-\d{1,5}\b")
URL_PATTERN = re.compile(r"https?://[^\s<>\"')\]]+")
DATE_PATTERN = re.compile(r"Original Issue Date:\s*([A-Za-z]+)\s+(\d{1,2}),\s*(\d{4})")
SEVERITY_PATTERN = re.compile(r"Severity Rating:\s*([A-Za-z]+)")


class ParseError(ValueError):
    pass


def _clean(text: str) -> str:
    return re.sub(r"[ \t\xa0]+", " ", text).strip()


def _issue_date(text: str) -> date | None:
    match = DATE_PATTERN.search(text.replace("\xa0", " "))
    if not match:
        return None
    month, day, year = match.groups()
    return datetime.strptime(f"{month} {day} {year}", "%B %d %Y").date()


def _code_span(soup: BeautifulSoup, code: str) -> Tag:
    for span in soup.find_all(class_=re.compile(r"subhead")):
        if code in span.get_text():
            return span
    raise ParseError(f"{code}: no subhead span contains the advisory code")


def _sections(container: Tag) -> dict[str, str]:
    for anchor in container.find_all("a", href=True):
        href = str(anchor["href"]).strip()
        if href.startswith("http"):
            # Keep the visible text: CWE links show "CWE-399" but some point at a different id.
            label = _clean(anchor.get_text(" "))
            anchor.replace_with(f" {href} " if label == href else f" {label} {href} ")
    for item in container.find_all("li"):
        item.insert_before("\n")
    for header in container.find_all(class_=re.compile(r"verblue")):
        header.replace_with(f"{SECTION_MARK}{_clean(header.get_text(' '))}{SECTION_MARK}")

    parts = container.get_text().split(SECTION_MARK)
    sections: dict[str, str] = {}
    previous = None
    for name, chunk in zip(parts[1::2], parts[2::2]):
        body = [line for line in (_clean(raw) for raw in chunk.splitlines()) if line]
        # "CVE Name" and "CWE Name" put their ids inside the header itself.
        if name.startswith(("CVE Name", "CWE Name")):
            name, rest = name[:8], name[8:].strip()
            body = [rest, *body] if rest else body
        if not name and previous:
            # A few 2005 pages contain an empty header mid-section.
            sections[previous] = "\n".join(filter(None, [sections[previous], *body]))
            continue
        if not name or name in BOILERPLATE_SECTIONS:
            continue
        sections[name] = "\n".join(body)
        previous = name
    return sections


def parse_advisory(code: str, html: str) -> dict:
    soup = BeautifulSoup(html, "html.parser")
    code_span = _code_span(soup, code)
    container = code_span.find_parent("td")
    if container is None:
        raise ParseError(f"{code}: code span is not inside a table cell")

    title_tag = code_span.find_next("b")
    title = _clean(title_tag.get_text()) if title_tag else ""
    if not title:
        raise ParseError(f"{code}: no title after the code span")

    header_text = container.get_text(" ")
    severity = SEVERITY_PATTERN.search(header_text)
    issued = _issue_date(header_text)
    if issued is None:
        raise ParseError(f"{code}: no 'Original Issue Date' in the header")

    sections = _sections(container)
    body_text = "\n".join(sections.values())
    cve_ids = sorted({f"CVE-{year}-{num}" for year, num in CVE_PATTERN.findall(body_text)})
    affected = sections.get("Software Affected") or sections.get("Systems Affected") or ""

    return {
        "code": code,
        "kind": code[:4],
        "title": title,
        "issue_date": issued.isoformat(),
        "severity": severity.group(1).upper() if severity else None,
        "affected": [line for line in affected.splitlines() if line],
        "cve_ids": cve_ids,
        "cwe_ids": sorted(set(CWE_PATTERN.findall(body_text))),
        "reference_urls": sorted(set(URL_PATTERN.findall(sections.get("References", "")))),
        "sections": sections,
    }
