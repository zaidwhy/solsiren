"""Polite, cached fetching of CERT-In advisory pages.

CERT-In answers an unknown advisory code with HTTP 200 and a placeholder page,
so absence is detected from the body, never from the status code.
"""

import hashlib
import logging
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger(__name__)

BASE_URL = "https://www.cert-in.org.in/s2cMainServlet"
USER_AGENT = "solsiren/0.1 (+https://github.com/zaidwhy/solsiren)"
MIN_INTERVAL_S = 1.0
TIMEOUT_S = 30
RETRY_BACKOFF_S = (5, 20, 60)
MAX_PAGE_BYTES = 2_000_000
NOT_AVAILABLE_MARKER = "Page Requested Currently Not available"

CODE_PATTERN = re.compile(r"^(CIVN|CIAD)-(\d{4})-(\d{4})$")
PAGE_IDS = {"CIVN": "PUBVLNOTES01", "CIAD": "PUBVLNOTES02"}


@dataclass(frozen=True)
class Snapshot:
    code: str
    url: str
    html: str
    sha256: str
    exists: bool


def advisory_url(code: str) -> str:
    match = CODE_PATTERN.match(code)
    if not match:
        raise ValueError(f"advisory code {code!r} must look like CIVN-2026-0001 or CIAD-2026-0001")
    return f"{BASE_URL}?pageid={PAGE_IDS[match.group(1)]}&VLCODE={code}"


class Fetcher:
    """One request per MIN_INTERVAL_S; pages already on disk are never refetched."""

    def __init__(self, snapshot_dir: Path):
        self.snapshot_dir = snapshot_dir
        self.snapshot_dir.mkdir(parents=True, exist_ok=True)
        self._last_request = 0.0

    def get(self, code: str) -> Snapshot:
        url = advisory_url(code)
        path = self.snapshot_dir / f"{code}.html"
        if path.exists():
            html = path.read_text(encoding="utf-8")
        else:
            html = self._download(url)
            path.write_text(html, encoding="utf-8")
        return Snapshot(
            code=code,
            url=url,
            html=html,
            sha256=hashlib.sha256(html.encode("utf-8")).hexdigest(),
            exists=NOT_AVAILABLE_MARKER not in html,
        )

    def _download(self, url: str) -> str:
        # A slow answer from CERT-In means it is under load: back off, do not hammer.
        for attempt, backoff_s in enumerate(RETRY_BACKOFF_S, start=1):
            try:
                body = self._request(url)
                break
            except (TimeoutError, urllib.error.URLError) as error:
                log.warning("attempt %d for %s failed (%s), retrying in %ss", attempt, url, error, backoff_s)
                time.sleep(backoff_s)
        else:
            body = self._request(url)
        if len(body) > MAX_PAGE_BYTES:
            raise ValueError(f"{url} exceeded the {MAX_PAGE_BYTES} byte page limit")
        log.info("fetched %s (%d bytes)", url, len(body))
        return body.decode("utf-8", errors="replace")

    def _request(self, url: str) -> bytes:
        wait = MIN_INTERVAL_S - (time.monotonic() - self._last_request)
        if wait > 0:
            time.sleep(wait)
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT_S) as response:
                return response.read(MAX_PAGE_BYTES + 1)
        finally:
            self._last_request = time.monotonic()
