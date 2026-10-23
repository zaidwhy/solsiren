import pytest

from solsiren import fetch
from solsiren.fetch import Fetcher

PAGE = "<html>CIVN-2026-0001</html>"


@pytest.fixture
def no_sleep(monkeypatch):
    monkeypatch.setattr(fetch.time, "sleep", lambda seconds: None)


def test_timeout_is_retried_then_page_is_cached(tmp_path, monkeypatch, no_sleep):
    answers = iter([TimeoutError("read timed out"), PAGE.encode()])

    def flaky(self, url):
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(Fetcher, "_request", flaky)
    snapshot = Fetcher(tmp_path).get("CIVN-2026-0001")
    assert snapshot.exists and (tmp_path / "CIVN-2026-0001.html").read_text() == PAGE


def test_persistent_timeout_gives_up_and_caches_nothing(tmp_path, monkeypatch, no_sleep):
    def always_slow(self, url):
        raise TimeoutError("read timed out")

    monkeypatch.setattr(Fetcher, "_request", always_slow)
    with pytest.raises(TimeoutError):
        Fetcher(tmp_path).get("CIVN-2026-0001")
    assert not (tmp_path / "CIVN-2026-0001.html").exists()


def test_placeholder_page_is_not_an_advisory(tmp_path, monkeypatch):
    monkeypatch.setattr(Fetcher, "_request", lambda self, url: fetch.NOT_AVAILABLE_MARKER.encode())
    assert not Fetcher(tmp_path).get("CIVN-2026-9999").exists
