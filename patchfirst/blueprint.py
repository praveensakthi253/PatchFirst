"""Client for NVIDIA's vulnerability-analysis blueprint.

The blueprint does the AI analysis. This file only sends it work and reads the answers.
https://github.com/NVIDIA-AI-Blueprints/vulnerability-analysis
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from urllib.parse import quote

import requests

from .scanner import Finding, split_image

DEFAULT_URL = "http://localhost:26466"

AFFECTED = "affected"
NOT_AFFECTED = "not_affected"
UNKNOWN = "unknown"
STATUSES = (AFFECTED, NOT_AFFECTED, UNKNOWN)

RUNNING = ("submitted", "running")
FINISHED = ("success", "failure", "interrupted")

# The same patterns the blueprint uses to validate IDs.
_VULN_ID = re.compile(
    r"CVE-[0-9]{4}-[0-9]{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}"
)


class BlueprintError(Exception):
    """The blueprint could not be reached or gave an unusable reply."""


@dataclass(frozen=True)
class Verdict:
    vuln_id: str
    status: str
    detail: str = ""


def supported(vuln_id: str) -> bool:
    return bool(_VULN_ID.fullmatch(vuln_id))


def build_request(image: str, findings: list[Finding]) -> dict:
    """Build the request body. The blueprint rejects extra fields and duplicate IDs."""
    name, tag = split_image(image)
    vulns = []
    for finding in {f.vuln_id: f for f in findings}.values():
        if not supported(finding.vuln_id):
            raise BlueprintError(f"The blueprint does not accept the ID {finding.vuln_id}.")
        entry = {"vuln_id": finding.vuln_id}
        if finding.packages:
            package = finding.packages[0]
            if package.name:
                entry["package_hint"] = package.name
            if package.installed:
                entry["version_hint"] = package.installed
        vulns.append(entry)
    if not vulns:
        raise BlueprintError("Choose at least one vulnerability to analyse.")
    return {"vulns": vulns, "image_name": name, "image_tag": tag}


def _judge(result: dict) -> tuple[str, str]:
    """Read one result. Only a clear, successful answer counts; everything else is unknown."""
    if result.get("success") is not True:
        return UNKNOWN, f"Analysis failed: {result.get('error') or 'no reason given'}"
    status = result.get("vex_status")
    if status not in (AFFECTED, NOT_AFFECTED):
        return UNKNOWN, f"No clear answer (status: {status})"
    return status, str(result.get("vex_justification") or "")


def read_verdicts(job: dict, image: str, requested: list[str]) -> list[Verdict]:
    """Return exactly one verdict for every requested ID, using unknown whenever in doubt."""
    def all_unknown(why: str) -> list[Verdict]:
        return [Verdict(vuln_id, UNKNOWN, why) for vuln_id in requested]

    if job.get("status") != "success":
        return all_unknown(f"Job ended as {job.get('status')}: {job.get('error') or 'no reason given'}")
    output = job.get("output")
    if not isinstance(output, dict) or not isinstance(output.get("results"), list):
        return all_unknown("The job returned no readable results.")
    if (output.get("image_name"), output.get("image_tag")) != split_image(image):
        return all_unknown("The results are for a different image.")

    found: dict[str, list[dict]] = {}
    for result in output["results"]:
        if isinstance(result, dict):
            found.setdefault(str(result.get("vuln_id")), []).append(result)

    verdicts = []
    for vuln_id in requested:
        matches = found.get(vuln_id, [])
        if len(matches) == 1:
            verdicts.append(Verdict(vuln_id, *_judge(matches[0])))
        else:
            why = "More than one result was returned." if matches else "No result was returned."
            verdicts.append(Verdict(vuln_id, UNKNOWN, why))
    return verdicts


class Client:
    def __init__(self, url: str | None = None):
        self.url = (url or os.environ.get("BLUEPRINT_URL") or DEFAULT_URL).rstrip("/")

    def _call(self, method: str, path: str, body: dict | None = None, allow: tuple[int, ...] = ()) -> dict:
        try:
            response = requests.request(method, self.url + path, json=body, timeout=60)
        except requests.RequestException as exc:
            raise BlueprintError(f"Could not reach the blueprint at {self.url}.") from exc
        if not response.ok and response.status_code not in allow:
            raise BlueprintError(f"The blueprint replied {response.status_code}: {response.text[:400]}")
        try:
            data = response.json()
        except ValueError as exc:
            raise BlueprintError("The blueprint's reply was not JSON.") from exc
        if not isinstance(data, dict):
            raise BlueprintError("The blueprint's reply was in an unexpected format.")
        return data

    def ready(self) -> None:
        """Raise BlueprintError unless the service and its workers are up."""
        if self._call("GET", "/ready").get("status") != "ready":
            raise BlueprintError("The blueprint is running but not ready.")

    def preflight(self, body: dict) -> list[str]:
        """Check keys and settings without using AI calls. Returns the problems found."""
        # 503 is the normal reply when a check fails, and its body lists what to fix.
        data = self._call("POST", "/preflight", body, allow=(503,))
        if data.get("ready") is True:
            return []
        problems = [
            f"{check.get('name')}: {check.get('message')} {check.get('remediation') or ''}".strip()
            for check in data.get("checks") or []
            if check.get("status") != "configured"
        ]
        return problems or ["The blueprint is not ready and gave no reason."]

    def submit(self, body: dict) -> str:
        job_id = self._call("POST", "/v1/workflow/async", body).get("job_id")
        if not isinstance(job_id, str) or not job_id:
            raise BlueprintError("The blueprint did not return a job ID.")
        return job_id

    def poll(self, job_id: str) -> dict:
        job = self._call("GET", f"/v1/workflow/async/job/{quote(job_id, safe='')}", allow=(404,))
        if "status" not in job:
            # A 404 means the blueprint has forgotten the job, so it can never finish.
            return {"status": "interrupted", "error": "The blueprint no longer has this job."}
        if job.get("status") not in RUNNING + FINISHED:
            raise BlueprintError(f"Unexpected job status: {job.get('status')}")
        return job
