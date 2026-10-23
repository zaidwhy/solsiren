"""Generate one-line advisory summaries with a model, under a hard spend cap.

The model only rephrases the advisory's own fields into a sentence; the grounded
check in `summary.py` rejects anything that introduces a CVE, version or product
the advisory does not contain. A rejected summary is retried once with the
offending terms named, then dropped. The rejection rate is reported, not hidden.

Run: `python -m solsiren.summarize data/advisories.jsonl data`
Needs OPENROUTER_API_KEY in the environment. Model and cap are env-overridable.
"""

import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from solsiren.summary import ungrounded_terms

API_URL = "https://openrouter.ai/api/v1/chat/completions"
MODEL = os.environ.get("SOLSIREN_MODEL", "google/gemini-2.5-flash-lite")
CAP_USD = float(os.environ.get("SOLSIREN_CAP_USD", "0.50"))
# Generous ceiling for a short advisory summary: a few hundred tokens each way.
WORST_CASE_USD_PER_CALL = 0.002
TIMEOUT_S = 60
RATE_LIMIT_BACKOFF_S = (5, 15, 45)

PROMPT = """Write one plain sentence (at most 30 words) summarising this security advisory.
Use only the facts given below. Do not invent any product, version, or identifier.
Do not add a CVE, CWE, or version number that is not listed. No preamble, just the sentence.

Title: {title}
Severity: {severity}
Affected: {affected}
CVE: {cves}

Summary:"""


class BudgetExceeded(RuntimeError):
    pass


def _prompt_for(record: dict) -> str:
    return PROMPT.format(
        title=record["title"],
        severity=record["severity"] or "unspecified",
        affected="; ".join(record["affected"]) or "not listed",
        cves=", ".join(record["cve_ids"]) or "none listed",
    )


def chat(prompt: str) -> str:
    """One OpenRouter completion. Isolated so tests can replace it."""
    key = os.environ.get("OPENROUTER_API_KEY")
    if not key:
        raise RuntimeError("OPENROUTER_API_KEY is not set")
    body = json.dumps({
        "model": MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": 80,
        "temperature": 0.2,
    }).encode("utf-8")
    request = urllib.request.Request(
        API_URL, data=body,
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
    )
    for backoff_s in (*RATE_LIMIT_BACKOFF_S, None):
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT_S) as response:
                payload = json.loads(response.read())
            return payload["choices"][0]["message"]["content"].strip()
        except urllib.error.HTTPError as error:
            if error.code == 429 and backoff_s is not None:
                time.sleep(backoff_s)
                continue
            raise
    raise RuntimeError("unreachable")


def grounded_summary(record: dict, chat_fn=chat) -> str | None:
    """A grounded summary, or None if the model keeps inventing facts."""
    summary = chat_fn(_prompt_for(record))
    offenders = ungrounded_terms(summary, record)
    if not offenders:
        return summary
    retry_prompt = (_prompt_for(record)
                    + f"\n\nYour previous attempt used terms not in the advisory: "
                      f"{', '.join(offenders)}. Rewrite using only the facts above.")
    summary = chat_fn(retry_prompt)
    return summary if not ungrounded_terms(summary, record) else None


def main(advisories_path: Path, out_dir: Path, chat_fn=chat) -> int:
    records = [json.loads(line) for line in advisories_path.read_text(encoding="utf-8").splitlines() if line]
    out_path = out_dir / "summaries.jsonl"
    done = {}
    if out_path.exists():
        for line in out_path.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            done[row["code"]] = row

    out_dir.mkdir(parents=True, exist_ok=True)

    def flush() -> None:
        tmp = out_path.with_suffix(".jsonl.tmp")
        with tmp.open("w", encoding="utf-8", newline="\n") as out:
            for code in sorted(done):
                out.write(json.dumps(done[code], ensure_ascii=False) + "\n")
        tmp.replace(out_path)

    generated = rejected = 0
    spent = 0.0
    try:
        for record in records:
            prior = done.get(record["code"])
            if prior and prior["source_sha256"] == record["source_sha256"]:
                continue  # unchanged advisory already summarised
            if spent + WORST_CASE_USD_PER_CALL > CAP_USD:
                raise BudgetExceeded(f"stopped at ${spent:.4f}, cap ${CAP_USD}")
            summary = grounded_summary(record, chat_fn)
            spent += WORST_CASE_USD_PER_CALL
            if summary is None:
                rejected += 1
                continue
            done[record["code"]] = {"code": record["code"], "source_sha256": record["source_sha256"],
                                    "model": MODEL, "summary": summary}
            generated += 1
            if generated % 10 == 0:
                flush()  # checkpoint so a mid-run API failure never loses progress
    except BudgetExceeded as stop:
        print(f"budget: {stop}")
    except urllib.error.HTTPError as api_error:
        print(f"stopped on API error {api_error.code} ({api_error.reason}); progress saved")
    finally:
        flush()

    attempted = generated + rejected
    rate = f"{rejected / attempted:.1%}" if attempted else "n/a"
    print(f"generated {generated}, rejected {rejected} (rejection rate {rate}), "
          f"total summaries {len(done)}, est. spend ${spent:.4f}")
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1] if len(sys.argv) > 1 else "data/advisories.jsonl"),
                  Path(sys.argv[2] if len(sys.argv) > 2 else "data")))
