# CLAUDE.md - solsiren

CERT-In advisories as structured, source-verifiable data, plus a KEV warning-lag study. Private, work in progress, publication gated.
Doc of record: `HANDOFF.md` - read it before changing anything.

## Run

| What | Command |
|---|---|
| Activate env | `.venv\Scripts\activate` (Python 3.12, `py -3.12 -m venv .venv`) |
| Install | `.venv\Scripts\python -m pip install -e .[dev]` |
| Run | `python -m solsiren.crawl <year>`, `.records snapshots data`, `.kev data/advisories.jsonl cache/kev.json data`, `.summarize <jsonl> data` |
| Tests | `.venv\Scripts\python -m pytest -q` - expected: `23 passed` |
| Lint / typecheck | none configured |
| Build | n/a |

## Deploy

- Provider: none (local, private repo). No CI. Do not publish: gate is CERT-In's reply to the permission email (`CERT-IN-PERMISSION-EMAIL.md`, sent by Zaid).
- Secrets (names only): `OPENROUTER_API_KEY` for summaries.

## Layout

```
solsiren/   fetch, crawl, parse, records, kev, summarize, summary, coverage
tests/      one test file per module
snapshots/  fetched pages (gitignored)   data/  JSONL output (gitignored)   cache/  KEV json
```

## Definition of done (for any change here)

- Tests green with the count above (run, not assumed); new logic tested; bug fixes have a reproducing test.
- `python -m solsiren.records snapshots <tmpdir>` still rejects 0 of 2845 records.
- Docs updated if commands, config or results changed (README, HANDOFF.md).
- Committed; `git fetch origin` then push; `git status -sb` clean.
- No U+2014, no attribution, no secrets, no invented numbers.

## Gotchas

- CERT-In returns HTTP 200 for unknown codes; check the body, not the status.
- Crawl is one request per second with a repo-naming User-Agent; never refetch cached pages.

## Do not

- Do not use a language model for field extraction; summaries only, behind the grounding gate.
- Do not commit `data/` or republish full advisory text.
