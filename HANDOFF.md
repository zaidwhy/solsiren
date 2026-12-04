# solsiren handoff

Updated 2026-12-04.

## Gate

2026-12-04: repo made public. CERT-In never replied to the permission email (23 Oct) or the follow-ups (30 Oct, 14 Nov, which said silence by 30 Nov means codes, dates, CVE ids and links only). `public/` holds exactly those fields via `solsiren/public.py`; `data/` stays gitignored. If CERT-In ever grants permission, titles, severity and affected products can be added to the export.

## State

- Full crawl 2021-2026 complete and verified: every year's walked count matches CERT-In's list page (CIVN 2021-2026: 390/488/397/360/390/521; CIAD: 47/34/47/63/55/53). 2,845 records, 0 rejected by the schema.
- Parser: 0 failures across all years; CVE ids matched raw pages exactly on the sampled check.
- Grounded-summary check added (`solsiren/summary.py`): rejects any summary naming a CVE, version or product absent from the advisory; allows standard security acronyms. 17 tests pass.

## Headline result (KEV lag, catalog 2026.10.21)

CERT-In advisory issue date vs CISA KEV dateAdded, same CVE, earliest CERT-In advisory per CVE, counted only from the KEV launch (2021-11-03) so the launch backfill is excluded.

- 501 CVE pairs in window.
- Who warned first: CISA KEV 274, CERT-In 191, same day 36. So when they differ, KEV lists first ~59% of the time.
- But timing is close: median lag -1 day, and 47% of pairs fall within +/-3 days of each other.
- Long right tail (mean +34.8): CERT-In sometimes warns on disclosure years before a CVE is ever marked exploited (max +1559d); the worst late case is -626d (CVE-2022-0543, a real late bundled advisory, not a data bug).
- PHP2Shell (CVE-2026-109618/109619) is NOT in KEV as of this catalog: the most-hyped bug of the week has no CISA-confirmed exploitation. Good post angle.

## Summaries

`solsiren/summarize.py`: grounded one-line summaries via OpenRouter (model/cap env-overridable), grounding gate + one retry, 429 backoff, incremental checkpoint every 10. Live-verified on real advisories, high quality, 0 rejected on the smoke set. OpenRouter key was near-empty on 2026-10-23 (~$0.077 of $2.10 left), so running 2026 only (574 records) for now; flash-lite routes near-free. Full-history backfill waits on a top-up.

## Next (in order)

1. (running) Summarise 2026: `SOLSIREN_CAP_USD=1.20 python -m solsiren.summarize data/advisories-2026.jsonl data`.
2. HOLD until the OpenRouter key is topped up (summaries stay local unless CERT-In grants permission):
   - Daily GitHub Action (step 7): incremental crawl of the current year + KEV refresh + record rebuild + summarise new codes.
   - Full-history summary backfill.
   - Publish (step 8): repo public DONE 2026-12-04 (codes, dates, CVE ids, links only). Hugging Face dataset not made; optional.

Plan with probe notes: kept in the session scratchpad; the decisions that matter are copied above and in the README.
