import json
import subprocess

import pytest

from patchfirst import scanner
from patchfirst.scanner import ScanError, check_version, parse_report, scan_image, split_image


@pytest.mark.parametrize("image, expected", [
    ("python:3.9-slim", ("python", "3.9-slim")),
    ("ghcr.io/org/my_app:v1.2", ("ghcr.io/org/my_app", "v1.2")),
    ("localhost:5000/app:1", ("localhost:5000/app", "1")),
])
def test_valid_images(image, expected):
    assert split_image(image) == expected


@pytest.mark.parametrize("image", [
    "", "python", "--config=/etc/passwd:1", "python:3.9; rm -rf /", "python:$(id)", "python:3.9 x",
    "python:3.9\nx", "../etc:1", "a:1:2", "localhost:5000/app", "a" * 400 + ":1",
])
def test_rejects_bad_images(image):
    with pytest.raises(ScanError):
        split_image(image)


@pytest.mark.parametrize("version", ["0.69.4", "v0.69.5", "0.69.6"])
def test_malicious_trivy_is_blocked(version):
    with pytest.raises(ScanError, match="malicious"):
        check_version(version)


@pytest.mark.parametrize("version", ["", "latest", "0.69.3", "0.76.2"])
def test_only_the_pinned_trivy_is_allowed(version):
    with pytest.raises(ScanError, match="required"):
        check_version(version)


def test_pin_is_not_a_malicious_version():
    assert scanner.PINNED_TRIVY not in scanner.MALICIOUS_TRIVY
    check_version(scanner.PINNED_TRIVY)


def fake_trivy(monkeypatch, version=scanner.PINNED_TRIVY, code=0, output='{"SchemaVersion": 2}'):
    calls = []

    def run(command, **options):
        calls.append((command, options))
        if command[1] == "version":
            return subprocess.CompletedProcess(command, 0, json.dumps({"Version": version}), "")
        return subprocess.CompletedProcess(command, code, output, "boom")

    monkeypatch.setattr(scanner.shutil, "which", lambda _: "/bin/trivy")
    monkeypatch.setattr(scanner.subprocess, "run", run)
    return calls


def test_command_is_a_list_and_never_uses_a_shell(monkeypatch):
    calls = fake_trivy(monkeypatch)
    assert scan_image("python:3.9-slim").findings == []
    for command, options in calls:
        assert isinstance(command, list)
        assert not options.get("shell")
    assert calls[-1][0][-1] == "python:3.9-slim"


def test_malicious_trivy_never_scans(monkeypatch):
    calls = fake_trivy(monkeypatch, version="0.69.4")
    with pytest.raises(ScanError, match="malicious"):
        scan_image("python:3.9-slim")
    assert len(calls) == 1


@pytest.mark.parametrize("options", [{"code": 1}, {"output": "oops"}, {"output": "[]"}, {"output": "{}"}])
def test_failed_scan_is_an_error_and_not_a_clean_result(monkeypatch, options):
    fake_trivy(monkeypatch, **options)
    with pytest.raises(ScanError):
        scan_image("python:3.9-slim")


def entry(**changes):
    return {"VulnerabilityID": "CVE-1900-0001", "PkgName": "a", "InstalledVersion": "1",
            "Severity": "LOW", **changes}


def report(*entries):
    return {"SchemaVersion": 2, "Metadata": {"ImageID": "sha256:abc"},
            "Results": [{"Target": "t", "Vulnerabilities": list(entries)}, {"Target": "empty"}]}


def test_groups_packages_and_keeps_the_worst_rating():
    scan = parse_report(report(
        entry(), entry(),
        entry(PkgName="b", Severity="CRITICAL", FixedVersion="2", CVSS={"nvd": {"V3Score": 9.8}}),
    ), "x:1")
    [finding] = scan.findings
    assert [p.name for p in finding.packages] == ["a", "b"]
    assert (finding.severity, finding.cvss, finding.has_fix) == ("CRITICAL", 9.8, True)


def test_missing_id_is_an_error():
    with pytest.raises(ScanError):
        parse_report(report(entry(VulnerabilityID="")), "x:1")


def test_rebuilt_image_gets_a_new_key():
    old, new = report(), report()
    new["Metadata"]["ImageID"] = "sha256:def"
    assert parse_report(old, "x:1").key != parse_report(new, "x:1").key
