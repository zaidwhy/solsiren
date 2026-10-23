# solsiren

When the Sun flares, the light arrives in minutes and the storm a day or more later. Advisories work the same way: CERT-In warns, and some time later the world confirms the flaw is being exploited. solsiren measures that gap.

It turns every CERT-In vulnerability note (CIVN) and advisory (CIAD) since 2005 into one JSON record, joins each CVE to CISA's Known Exploited Vulnerabilities catalogue, and keeps every record traceable to the page it came from.

## The rules

- **Extraction is deterministic.** Fields come from CERT-In's own section markup, never from a language model. A page the parser cannot read fails loudly with its code; it is not skipped.
- **Facts, not copies.** Records hold the code, title, dates, severity, affected software, CVE and CWE ids and reference links, plus the source URL and the SHA-256 of the page as fetched. Full advisory text is not republished.
- **A missing page is a body, not a status.** CERT-In answers an unknown code with HTTP 200 and a placeholder page; the crawler checks the body.
- **One request per second**, with a User-Agent naming this repo. Pages already fetched are never fetched again.

## Status

Work in progress. The parser reads 34 sampled pages from 2005 to 2026 with no failures; CVE ids extracted match the raw pages on all 34.

## Run

```
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -e .[dev]
.venv\Scripts\python -m pytest -q
.venv\Scripts\python -m solsiren.crawl 2026        # walk 2026 codes, check against the list page
.venv\Scripts\python -m solsiren.coverage snapshots # field coverage over fetched pages
```

Data is from CERT-In (cert-in.org.in), the Indian Computer Emergency Response Team. This project is not affiliated with CERT-In.
