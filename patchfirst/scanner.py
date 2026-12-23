"""Run Trivy and turn its JSON into one Finding per vulnerability ID."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field

PINNED_TRIVY = "0.77.0"
# Published by attackers during the March 2026 supply chain compromise (CVE-2026-33634).
MALICIOUS_TRIVY = frozenset({"0.69.4", "0.69.5", "0.69.6"})

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")

# Optional registry host (with optional port), lowercase path parts, then a required tag.
_IMAGE = re.compile(
    r"(?P<name>(?:[a-zA-Z0-9][a-zA-Z0-9.-]*(?::[0-9]{1,5})?/)?"
    r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*)"
    r":(?P<tag>[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})"
)


class ScanError(Exception):
    """The scan could not be trusted or completed. The message is safe to show."""


@dataclass(frozen=True)
class Package:
    name: str
    installed: str
    fixed: str = ""
    target: str = ""


@dataclass
class Finding:
    vuln_id: str
    severity: str = "UNKNOWN"
    title: str = ""
    url: str = ""
    cvss: float | None = None
    packages: list[Package] = field(default_factory=list)

    @property
    def has_fix(self) -> bool:
        return any(p.fixed for p in self.packages)


@dataclass
class Scan:
    image: str
    image_id: str
    findings: list[Finding]
    sample: bool = False

    @property
    def key(self) -> str:
        """Identifies the exact image contents.

        A tag can be moved to a new build. Including Trivy's image ID stops an old verdict or
        review from being applied to different contents.
        """
        return f"{self.image}#{self.image_id}"


def split_image(image: str) -> tuple[str, str]:
    """Validate an image reference and return (name, tag). Rejects anything unusual."""
    image = image.strip()
    match = _IMAGE.fullmatch(image) if len(image) <= 300 else None
    if not match:
        raise ScanError("Enter an image as name:tag, for example python:3.9-slim.")
    return match["name"], match["tag"]


def check_version(version: str) -> None:
    """Allow only the pinned Trivy version."""
    version = version.strip().removeprefix("v")
    if version in MALICIOUS_TRIVY:
        raise ScanError(
            f"Trivy {version} is a malicious release (CVE-2026-33634). Remove it, treat this "
            "computer's credentials as exposed, and rotate them."
        )
    if version != PINNED_TRIVY:
        raise ScanError(f"Trivy {PINNED_TRIVY} is required, but found {version or 'no version'}.")


def _run(command: list[str], timeout: int) -> str:
    """Run a command given as a list. shell=True is never used, so input cannot become code."""
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise ScanError(f"Trivy did not finish within {timeout} seconds.") from exc
    except OSError as exc:
        raise ScanError(f"Trivy could not be started: {exc}") from exc
    if done.returncode != 0:
        raise ScanError(f"Trivy failed: {done.stderr.strip()[-600:] or 'no error message'}")
    return done.stdout


def _load(text: str) -> dict:
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ScanError("Trivy did not return valid JSON.") from exc
    if not isinstance(data, dict):
        raise ScanError("Trivy returned JSON in an unexpected format.")
    return data


def scan_image(image: str, timeout: int = 900) -> Scan:
    name, tag = split_image(image)
    trivy = shutil.which("trivy")
    if not trivy:
        raise ScanError(f"Trivy is not installed. Install version {PINNED_TRIVY}; see README.md.")
    version = _load(_run([trivy, "version", "--format", "json"], 30)).get("Version")
    check_version(str(version or ""))
    image = f"{name}:{tag}"
    output = _run(
        [trivy, "image", "--quiet", "--scanners", "vuln", "--format", "json", image], timeout
    )
    return parse_report(_load(output), image)


def _best_cvss(entry: dict) -> float | None:
    scores = [
        source[key]
        for source in (entry.get("CVSS") or {}).values()
        if isinstance(source, dict)
        for key in ("V3Score", "V40Score")
        if isinstance(source.get(key), (int, float))
    ]
    return float(max(scores)) if scores else None


def parse_report(data: dict, image: str, sample: bool = False) -> Scan:
    """Group Trivy's per-package rows into one Finding per vulnerability ID."""
    if "SchemaVersion" not in data:
        # Without this check, an unrelated JSON file would look like a clean scan.
        raise ScanError("This is not a Trivy JSON report.")
    findings: dict[str, Finding] = {}
    for result in data.get("Results") or []:
        for entry in result.get("Vulnerabilities") or []:
            vuln_id = str(entry.get("VulnerabilityID") or "").strip()
            if not vuln_id:
                raise ScanError("Trivy reported a vulnerability without an ID.")
            severity = str(entry.get("Severity") or "UNKNOWN").upper()
            if severity not in SEVERITIES:
                severity = "UNKNOWN"
            finding = findings.setdefault(vuln_id, Finding(vuln_id, severity))
            # Packages can be rated differently. Keep the worst rating.
            finding.severity = min(finding.severity, severity, key=SEVERITIES.index)
            finding.title = finding.title or str(entry.get("Title") or "")
            finding.url = finding.url or str(entry.get("PrimaryURL") or "")
            score = _best_cvss(entry)
            if score is not None:
                finding.cvss = max(score, finding.cvss or 0.0)
            package = Package(
                name=str(entry.get("PkgName") or ""),
                installed=str(entry.get("InstalledVersion") or ""),
                fixed=str(entry.get("FixedVersion") or ""),
                target=str(result.get("Target") or ""),
            )
            if package not in finding.packages:
                finding.packages.append(package)
    image_id = str((data.get("Metadata") or {}).get("ImageID") or "unknown")
    return Scan(image, image_id, list(findings.values()), sample)
