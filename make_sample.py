"""Rebuild sample_data/.

Everything here is made up. The IDs use the year 1900 so they can never match a real vulnerability.
The files follow the same formats as Trivy, CISA and the blueprint, so they test the real parsers.
"""
import json
from pathlib import Path

FOLDER = Path(__file__).parent / "sample_data"

# number, severity, CVSS, package, installed, fixed, on the KEV list, AI answer
ROWS = [
    (1, "CRITICAL", 9.8, "demo-tls", "1.0.1", "1.0.2", True, "affected"),
    (2, "HIGH", 8.1, "demo-xml", "2.4.0", "2.4.3", True, "not_affected"),
    (3, "CRITICAL", 9.1, "demo-http", "3.1.0", "3.1.4", False, "affected"),
    (4, "HIGH", 7.5, "demo-image", "5.0.0", "", False, "not_affected"),
    (5, "HIGH", 7.8, "demo-shell", "4.2.0", "4.2.1", False, "failed"),
    (6, "MEDIUM", 5.9, "demo-json", "1.9.0", "1.9.2", False, "affected"),
    (7, "MEDIUM", 5.3, "demo-log", "0.8.0", "0.8.1", False, "not_affected"),
    (8, "LOW", 3.1, "demo-text", "7.0.0", "", False, None),
    (9, "CRITICAL", 9.4, "demo-queue", "6.2.0", "6.2.5", False, None),
    (10, "LOW", 2.7, "demo-time", "2.0.0", "2.0.1", True, "failed"),
]


def cve(number: int) -> str:
    return f"CVE-1900-{number:04d}"


def trivy_entry(row, package):
    number, severity, score, _, installed, fixed, *_ = row
    return {
        "VulnerabilityID": cve(number), "PkgName": package, "InstalledVersion": installed,
        "FixedVersion": fixed, "Severity": severity, "Title": f"SAMPLE: made-up flaw in {package}",
        "CVSS": {"nvd": {"V3Score": score}},
    }


def ai_result(number, answer):
    if answer == "failed":
        return {"vuln_id": cve(number), "success": False, "error": "SAMPLE: made-up failure"}
    return {"vuln_id": cve(number), "success": True, "vex_status": answer,
            "vex_justification": "SAMPLE: made-up AI explanation"}


def main():
    vulnerabilities = [trivy_entry(row, row[3]) for row in ROWS]
    vulnerabilities.append(trivy_entry(ROWS[0], "demo-tls-dev"))  # One flaw in two packages
    analysed = [row for row in ROWS if row[7]]
    image = {"image_name": "patchfirst-sample/web-app", "image_tag": "1.0"}
    files = {
        "trivy.json": {
            "SchemaVersion": 2, "ArtifactName": "patchfirst-sample/web-app:1.0",
            "Metadata": {"ImageID": "sample"},
            "Results": [{"Target": "sample packages", "Vulnerabilities": vulnerabilities}],
        },
        "kev.json": {"title": "SAMPLE: made-up list",
                     "vulnerabilities": [{"cveID": cve(row[0])} for row in ROWS if row[6]]},
        "blueprint_request.json": {"vulns": [{"vuln_id": cve(row[0])} for row in analysed], **image},
        "blueprint_job.json": {
            "job_id": "sample", "status": "success",
            "output": {**image, "success": False, "outcome": "partial",
                       "results": [ai_result(row[0], row[7]) for row in analysed]},
        },
    }
    FOLDER.mkdir(exist_ok=True)
    for name, data in files.items():
        (FOLDER / name).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
