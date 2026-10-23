# solsiren handoff

Updated 2026-10-23.

## Gate

The repo is private and `data/` is gitignored. Nothing is published until Zaid has emailed webmaster@cert-in.org.in for permission to reproduce advisory facts and told them about the links (CERT-In Copyright and Hyperlinking policies, read 2026-10-23). Dashboard task D-103.

## State

- Parser: 602 pages (32 sampled 2005-2025, all of 2026) parse with 0 failures; CVE ids matched raw pages exactly on the 34-page sample.
- 2026 walk is complete and verified: CIVN 521 codes, CIAD 53, both ending at the newest code on CERT-In's year list page.
- KEV join runs. Preliminary 2026-only result: 137 CVE pairs, KEV listed first in 96, CERT-In first in 36, same day 5, median lag -1 day. Not publishable yet: pairs whose earliest CERT-In advisory predates 2026 are wrong until 2021-2025 are crawled (CVE-2024-23222 shows -786 days for that reason).
- 9 tests pass (`.venv\Scripts\python -m pytest -q`).

## Next

1. Crawl 2021-2025, one year per run (`python -m solsiren.crawl 2025`); each year is about 20 minutes, and runs resume from `snapshots/`.
2. Re-run `solsiren.records` and `solsiren.kev`; read the lag distribution, not just the median.
3. Grounded LLM summaries (plan step 6), daily Action (step 7), publish after the CERT-In gate (step 8).

Plan with probe notes: kept in the session scratchpad; the decisions that matter are copied above and in the README.
