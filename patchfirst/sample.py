"""Load the made-up sample data."""
from __future__ import annotations

import json
from pathlib import Path

from .blueprint import read_verdicts
from .kev import KevList, parse
from .scanner import Scan, parse_report
from .store import Store

FOLDER = Path(__file__).resolve().parent.parent / "sample_data"
IMAGE = "patchfirst-sample/web-app:1.0"


def _read(name: str) -> dict:
    return json.loads((FOLDER / name).read_text(encoding="utf-8"))


def load(store: Store) -> tuple[Scan, KevList]:
    scan = parse_report(_read("trivy.json"), IMAGE, sample=True)
    if not store.verdicts(scan.key):
        job = _read("blueprint_job.json")
        requested = [entry["vuln_id"] for entry in _read("blueprint_request.json")["vulns"]]
        store.add_verdicts(scan.key, read_verdicts(job, IMAGE, requested))
    return scan, KevList(parse(_read("kev.json")), True, "Made-up sample list, not CISA's real one.")
