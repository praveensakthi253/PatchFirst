"""CISA's Known Exploited Vulnerabilities (KEV) list, cached for 24 hours."""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path

import requests

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CACHE = Path(".cache/kev.json")
MAX_AGE = 24 * 60 * 60


@dataclass(frozen=True)
class KevList:
    ids: frozenset[str]
    current: bool  # False when the download failed and the list is old or missing
    note: str

    def check(self, vuln_id: str) -> bool | None:
        """True: listed. False: not listed. None: cannot tell.

        CISA lists only CVE IDs. Others, such as Debian's DSA-... advisories, can cover a listed
        CVE under a different name, so their absence proves nothing.
        """
        vuln_id = vuln_id.upper()
        if vuln_id in self.ids:
            return True
        return False if self.current and vuln_id.startswith("CVE-") else None


def parse(data: object) -> frozenset[str]:
    entries = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(entries, list) or not entries:
        raise ValueError("CISA list is empty or in an unexpected format")
    try:
        ids = frozenset(entry["cveID"].strip().upper() for entry in entries)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("CISA list has an entry without a CVE ID") from exc
    # CISA states how many entries to expect. A mismatch means the list is incomplete.
    if "count" in data and data["count"] != len(entries):
        raise ValueError("CISA list is incomplete")
    return ids


def _read_cache(cache: Path) -> tuple[frozenset[str], float] | None:
    try:
        return parse(json.loads(cache.read_text(encoding="utf-8"))), cache.stat().st_mtime
    except (OSError, ValueError):
        return None


def load(cache: Path = CACHE, now: float | None = None) -> KevList:
    now = time.time() if now is None else now
    cached = _read_cache(cache)
    if cached and 0 <= now - cached[1] < MAX_AGE:
        return KevList(cached[0], True, f"CISA list loaded ({len(cached[0])} entries).")
    try:
        response = requests.get(KEV_URL, timeout=30)
        response.raise_for_status()
        ids = parse(response.json())
    except (requests.RequestException, ValueError):
        if cached:
            return KevList(cached[0], False, "CISA list is over 24 hours old and could not be updated.")
        return KevList(frozenset(), False, "CISA list could not be downloaded.")
    try:
        cache.parent.mkdir(parents=True, exist_ok=True)
        temporary = cache.with_suffix(".tmp")
        temporary.write_text(response.text, encoding="utf-8")
        os.replace(temporary, cache)  # Atomic, so a crash cannot leave half a file
    except OSError:
        pass  # The download is still good; it just is not cached
    return KevList(ids, True, f"CISA list downloaded ({len(ids)} entries).")
