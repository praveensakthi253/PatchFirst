import json
import os

import pytest
import requests

from patchfirst import kev

LIST = {"count": 1, "vulnerabilities": [{"cveID": "CVE-1900-0001"}]}


class Reply:
    text = json.dumps(LIST)

    def raise_for_status(self):
        pass

    def json(self):
        return LIST


def offline(*_, **__):
    raise requests.ConnectionError


def test_download_then_cache(tmp_path, monkeypatch):
    cache = tmp_path / "sub" / "kev.json"
    monkeypatch.setattr(kev.requests, "get", lambda *a, **k: Reply())
    assert kev.load(cache).check("cve-1900-0001") is True
    monkeypatch.setattr(kev.requests, "get", offline)
    cached = kev.load(cache)
    assert cached.current and cached.check("CVE-1900-0002") is False


def test_old_cache_cannot_prove_a_flaw_is_unlisted(tmp_path, monkeypatch):
    cache = tmp_path / "kev.json"
    cache.write_text(json.dumps(LIST))
    os.utime(cache, (0, 0))
    monkeypatch.setattr(kev.requests, "get", offline)
    old = kev.load(cache)
    assert old.check("CVE-1900-0001") is True
    assert old.check("CVE-1900-0002") is None


def test_no_list_at_all(tmp_path, monkeypatch):
    monkeypatch.setattr(kev.requests, "get", offline)
    assert kev.load(tmp_path / "kev.json").check("CVE-1900-0001") is None


@pytest.mark.parametrize("data", [
    None, {}, {"vulnerabilities": []}, {"vulnerabilities": [{}]}, {**LIST, "count": 2},
])
def test_broken_list_is_rejected(data):
    with pytest.raises(ValueError):
        kev.parse(data)


def test_ids_that_are_not_cves_cannot_be_checked():
    current = kev.KevList(frozenset({"CVE-1900-0001"}), True, "")
    for vuln_id in ("DSA-1-1", "TEMP-0000000-ABCDEF", "GHSA-2345-cfgh-jmpq"):
        assert current.check(vuln_id) is None
