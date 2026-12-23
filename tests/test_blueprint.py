import pytest
import requests

from patchfirst import blueprint
from patchfirst.blueprint import BlueprintError, Client, build_request, read_verdicts
from patchfirst.scanner import Finding, Package, ScanError

A, B = "CVE-1900-0001", "CVE-1900-0002"
IMAGE = "ghcr.io/org/app:1.0"


def job(*results, status="success", **output):
    return {"status": status, "output": {"image_name": "ghcr.io/org/app", "image_tag": "1.0",
                                         "results": list(results), **output}}


def good(vuln_id=A, status="not_affected"):
    return {"vuln_id": vuln_id, "success": True, "vex_status": status}


def statuses(reply, requested=(A,)):
    return [v.status for v in read_verdicts(reply, IMAGE, list(requested))]


def test_request_matches_the_documented_format():
    findings = [Finding(A, packages=[Package("ssl", "1")]), Finding(A), Finding(B)]
    assert build_request(IMAGE, findings) == {
        "vulns": [{"vuln_id": A}, {"vuln_id": B}],
        "image_name": "ghcr.io/org/app", "image_tag": "1.0",
    }
    assert build_request(IMAGE, findings[:1])["vulns"] == [
        {"vuln_id": A, "package_hint": "ssl", "version_hint": "1"}]


def test_request_rejects_bad_input():
    with pytest.raises(BlueprintError):
        build_request(IMAGE, [])
    with pytest.raises(BlueprintError):
        build_request(IMAGE, [Finding("TEMP-123")])
    with pytest.raises(ScanError):
        build_request("app", [Finding(A)])


def test_supported_ids():
    assert blueprint.supported("GHSA-2345-cfgh-jmpq")
    assert not blueprint.supported("GHSA-aaaa-bbbb-cccc")
    assert not blueprint.supported("CVE-1900-1")


def test_clear_answers_and_partial_success():
    failed = {"vuln_id": B, "success": False, "vex_status": "not_affected", "error": "x"}
    assert statuses(job(good(), failed), (A, B)) == ["not_affected", "unknown"]


@pytest.mark.parametrize("reply", [
    job(good(), status="failure"),
    job(good(), status="interrupted"),
    {"status": "success"},
    {"status": "success", "output": {"results": None}},
    job(),
    job("junk"),
    job(good(), good(status="affected")),
    job(good(), image_name="other"),
    job(good(), image_tag="2.0"),
    job({**good(), "success": "true"}),
    job({**good(), "success": None}),
    job(good(status=None)),
    job(good(status="NOT AFFECTED")),
    job(good(status="unknown")),
])
def test_anything_unclear_is_unknown(reply):
    assert statuses(reply) == ["unknown"]


class Reply:
    def __init__(self, code, data):
        self.status_code, self.data, self.ok, self.text = code, data, code < 400, str(data)

    def json(self):
        if self.data is None:
            raise ValueError
        return self.data


def client(monkeypatch, code, data):
    monkeypatch.setattr(blueprint.requests, "request", lambda *a, **k: Reply(code, data))
    return Client("http://test/")


def test_client_calls(monkeypatch):
    client(monkeypatch, 200, {"status": "ready"}).ready()
    assert client(monkeypatch, 202, {"job_id": "j"}).submit({}) == "j"
    assert client(monkeypatch, 200, {"status": "running"}).poll("j")["status"] == "running"
    assert client(monkeypatch, 200, {"ready": True, "checks": []}).preflight({}) == []


def test_preflight_lists_what_to_fix(monkeypatch):
    checks = [{"name": "key", "status": "missing", "message": "not set", "remediation": "Set it."},
              {"name": "ok", "status": "configured", "message": "fine"}]
    assert client(monkeypatch, 503, {"ready": False, "checks": checks}).preflight({}) == ["key: not set Set it."]
    assert client(monkeypatch, 503, {"detail": "down"}).preflight({})


def test_forgotten_job_ends_as_unknown(monkeypatch):
    reply = client(monkeypatch, 404, {"detail": "not found"}).poll("j")
    assert statuses(reply) == ["unknown"]


@pytest.mark.parametrize("code, data", [(500, {}), (200, None), (200, []), (200, {})])
def test_bad_replies_are_errors(monkeypatch, code, data):
    with pytest.raises(BlueprintError):
        client(monkeypatch, code, data).submit({})


def test_connection_failure(monkeypatch):
    def fail(*_, **__):
        raise requests.ConnectionError
    monkeypatch.setattr(blueprint.requests, "request", fail)
    with pytest.raises(BlueprintError, match="Could not reach"):
        Client("http://test").ready()
