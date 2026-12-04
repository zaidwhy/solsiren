# solsiren

![](.github/hero.webp)


When the Sun flares, the light arrives in minutes and the storm a day or more later. Advisories
work the same way: CERT-In warns, and some time later the world confirms the flaw is being
exploited. solsiren measures that gap. It turns CERT-In vulnerability notes (CIVN) and advisories
(CIAD) into one JSON record each, joins every CVE to CISA's Known Exploited Vulnerabilities
(KEV) catalogue, and keeps each record traceable to the page it came from.

It reads CERT-In's public pages (cert-in.org.in) and the CISA KEV JSON, and writes HTML
snapshots, JSONL records and a lag table inside the repo. Data is from CERT-In, the Indian
Computer Emergency Response Team; this project is not affiliated with CERT-In.

```
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -e .[dev]
.venv\Scripts\python -m pytest -q
.venv\Scripts\python -m solsiren.crawl 2026                       # walk 2026 codes, check against the list page
.venv\Scripts\python -m solsiren.records snapshots data            # snapshots -> data/advisories.jsonl
.venv\Scripts\python -m solsiren.coverage snapshots                # field coverage over fetched pages
.venv\Scripts\python -m solsiren.kev data/advisories.jsonl cache/kev.json data   # KEV lag table
```

## The rules

- **Extraction is deterministic.** Fields come from CERT-In's own section markup, never from a
  language model. A page the parser cannot read fails loudly with its code; it is not skipped.
- **Facts, not copies.** Records hold the code, title, dates, severity, affected software, CVE
  and CWE ids and reference links, plus the source URL and the SHA-256 of the page as fetched.
  Full advisory text is not republished, and the published export in `public/` is narrower
  still: codes, dates, CVE ids and links (see Status).
- **A missing page is a body, not a status.** CERT-In answers an unknown code with HTTP 200 and
  a placeholder page; the crawler checks the body.
- **One request per second**, with a User-Agent naming this repo. Pages already fetched are
  never fetched again.
- **Summaries are grounded.** `solsiren/summary.py` rejects a one-line summary that names a CVE,
  version or product absent from the advisory (standard security acronyms are allowed).

## Measured results

Warning lag, computed 2026-11-13 from `data/kev_lag.jsonl` (KEV catalogue version 2026.10.21).
Lag is KEV `dateAdded` minus the earliest CERT-In issue date for the same CVE; only advisories
issued from KEV's launch (2021-11-03) are counted, so the launch backfill is excluded.

| Measure | Value |
|---|---|
| CVE pairs in window | 501 (of 610 joined) |
| KEV listed first / CERT-In warned first / same day | 274 / 191 / 36 |
| Median lag | -1 day |
| Pairs within 3 days either way | 46.7% |
| Mean lag, maximum, minimum | +34.8 days, +1559, -626 |

So when the two differ, KEV lists first about 59% of the time (274 of 465), but the timing is
close. The long right tail is CERT-In warning on disclosure years before a CVE is marked
exploited; the worst late case is CVE-2022-0543, a real late bundled advisory, not a data bug.
Per the 2026-10-23 handoff, PHP2Shell (CVE-2026-109618/109619) was not in KEV at that catalogue
version; that was not re-checked against a newer catalogue.

Crawl, 2021 to 2026, re-run 2026-11-13 over the local snapshots (2,965 pages):
`python -m solsiren.records snapshots data` wrote 2,845 records, rejected 0. Walked counts match
CERT-In's list pages: CIVN 2021-2026 is 390/488/397/360/390/521, CIAD is 47/34/47/63/55/53.
Records span 2021-01-04 to 2026-10-23: 2,546 CIVN and 299 CIAD. Grounded one-line summaries
exist for 20 records so far.

## Architecture

| Module | Role |
|---|---|
| `fetch.py` | rate-limited, cached fetcher; hashes each page |
| `crawl.py` | walks codes upward per kind and year, stops after 10 missing, checks the list page |
| `parse.py` | section-markup parser (notes since 2005 share the same markup) |
| `records.py` | snapshots to schema-validated JSONL records |
| `kev.py` | joins CVEs to KEV, writes the lag table and summary |
| `summarize.py`, `summary.py` | budget-capped one-line summaries via OpenRouter, with the grounding gate, one retry, 429 backoff, checkpoint every 10 (needs `OPENROUTER_API_KEY`; `SOLSIREN_MODEL` and `SOLSIREN_CAP_USD` override) |
| `coverage.py` | per-page field coverage report |

## Tests

`.venv\Scripts\python -m pytest -q`: 25 passed in 0.4 s (4 Dec 2026, Windows 11).

## Status

Public since 4 Dec 2026, data limited to facts. CERT-In's Copyright Policy asks for permission before
reproducing its material, so a permission request went to webmaster@cert-in.org.in on 23 Oct 2026, with
follow-ups on 30 Oct and 14 Nov (text in `CERT-IN-PERMISSION-EMAIL.md`). The last one said that without a
reply by 30 Nov only advisory codes, dates, CVE ids and links would be published. No reply came.

So `public/` holds exactly that, written by `python -m solsiren.public data/advisories.jsonl data/kev_lag.jsonl public`:

- `public/advisories.jsonl`: 2,845 advisories (CIVN and CIAD, 2021 to 2026), each with code, kind, issue date,
  CVE ids and the link to its page on cert-in.org.in.
- `public/kev_lag.jsonl`: 610 CVE pairs with the CERT-In code and date, the CISA KEV date added and the lag in days.

Titles, severity, affected products, CWE ids, reference links and summaries stay local in `data/`
(gitignored). The crawler and parser are here, so anyone can rebuild the full records from CERT-In's own pages.
Held for now: the daily GitHub Action and the full-history summary backfill. Session state is in `HANDOFF.md`.

## Limits

- Crawled years are 2021 to 2026. The parser is written for the markup shared since 2005, but
  no pre-2021 page has been crawled.
- The lag join uses CVE ids found on the advisory; advisories with none (many Microsoft
  roundups) cannot be joined.
- Summaries cover 20 records; the rest wait on an OpenRouter budget top-up.
- No CI yet.

## License

None chosen yet, so no `LICENSE` file. The files in `public/` are facts (codes, dates, CVE ids, links); the
advisories themselves remain CERT-In's.
