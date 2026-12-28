import base64
import io
import subprocess
import urllib.error

import pytest

import controller
import propose
import publish


@pytest.fixture
def github(monkeypatch):
    calls, pulls = [], []
    old = f"image: {propose.IMAGE}@sha256:{'a' * 64}"

    def fake(method, path, body=None):
        calls.append(method)
        if path.startswith("pulls"):
            return pulls
        return {"content": base64.b64encode(old.encode()).decode(), "sha": "x"}

    monkeypatch.setattr(propose, "github", fake)
    monkeypatch.setattr(propose, "run", lambda *_: "sha256:" + "b" * 64)
    monkeypatch.setattr(propose.sys, "argv", ["propose.py", "tag"])
    return calls, pulls


def test_scanner_down_is_not_zero(monkeypatch):
    def down(ref):
        raise subprocess.TimeoutExpired("grype", 600)

    monkeypatch.setattr(controller.scan, "scan", down)
    report = publish.build(controller.scan_image("img", ["pod"]))["report"]
    assert report["status"] == "error"
    assert "total" not in report


def test_no_safer_image_no_pr(github, monkeypatch):
    monkeypatch.setattr(propose, "summary", lambda _: {"total": 3, "P1": 1, "exploited": 0})
    propose.main()
    assert set(github[0]) == {"GET"}


def test_existing_pr_not_duplicated(github):
    github[1].append({"number": 1})
    propose.main()
    assert set(github[0]) == {"GET"}


def test_failed_scan_no_pr(github, monkeypatch):
    def down(ref):
        raise subprocess.CalledProcessError(1, "grype")

    monkeypatch.setattr(propose, "summary", down)
    with pytest.raises(subprocess.CalledProcessError):
        propose.main()
    assert set(github[0]) == {"GET"}


@pytest.mark.parametrize("code, attempts", [(429, 3), (401, 1)])
def test_only_rate_limits_are_retried(monkeypatch, code, attempts):
    seen = []

    def refuse(request, timeout):
        seen.append(1)
        raise urllib.error.HTTPError("url", code, "no", {"retry-after": "1"}, io.BytesIO())

    monkeypatch.setenv("GITHUB_TOKEN", "fake")
    monkeypatch.setattr(propose.urllib.request, "urlopen", refuse)
    monkeypatch.setattr(propose.time, "sleep", lambda _: None)
    with pytest.raises(urllib.error.HTTPError):
        propose.github("GET", "pulls")
    assert len(seen) == attempts
