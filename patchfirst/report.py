"""Build the Markdown report."""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone

from .kev import KevList
from .ranking import PRIORITIES, Ranked
from .scanner import Scan
from .store import Review

SAMPLE_NOTICE = "SAMPLE DATA. The image, vulnerabilities and AI verdicts are made up."


def _cell(text: object) -> str:
    """Make outside text safe in a table: one line, with no HTML or Markdown formatting."""
    flat = html.escape(" ".join(str(text).split()), quote=False)
    return re.sub(r"([\\`*_\[\]|!])", r"\\\1", flat)


def _table(headers: list[str], rows: list[list[object]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    return lines + ["| " + " | ".join(_cell(c) for c in row) + " |" for row in rows]


def build(scan: Scan, ranked: list[Ranked], kev: KevList, history: list[Review]) -> str:
    lines = ["# PatchFirst report", ""]
    if scan.sample:
        lines += [f"> **{SAMPLE_NOTICE}**", ""]
    lines += [
        f"- Image: {_cell(scan.image)}",
        f"- Image ID: {_cell(scan.image_id)}",
        f"- Created: {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC",
        f"- {_cell(kev.note)}",
        "",
        "AI verdicts come from NVIDIA's vulnerability-analysis blueprint. PatchFirst adds the "
        "priority rules and the analyst review.",
        "",
        "## Summary",
        "",
    ]
    counts = [[p, sum(r.priority == p for r in ranked)] for p in PRIORITIES]
    lines += _table(["Priority", "Vulnerabilities"], counts)

    for priority in PRIORITIES:
        group = [r for r in ranked if r.priority == priority]
        if not group:
            continue
        lines += ["", f"## {priority}", ""]
        lines += _table(
            ["ID", "Severity", "Packages", "Fixed in", "AI verdict", "Analyst", "Reason"],
            [
                [
                    r.finding.vuln_id,
                    r.finding.severity.lower(),
                    ", ".join(dict.fromkeys(f"{p.name} {p.installed}" for p in r.finding.packages)),
                    ", ".join(dict.fromkeys(p.fixed for p in r.finding.packages if p.fixed)) or "no fix listed",
                    r.verdict.status.replace("_", " ") if r.verdict else "not analysed",
                    r.review.status.replace("_", " ") if r.review else "not reviewed",
                    r.reason,
                ]
                for r in group
            ],
        )

    lines += ["", "## Review history", ""]
    if history:
        lines += _table(
            ["Time", "ID", "Decision", "Reviewer", "Reason"],
            [[h.created_at, h.vuln_id, h.status.replace("_", " "), h.reviewer, h.reason] for h in history],
        )
    else:
        lines.append("No reviews yet.")
    return "\n".join(lines) + "\n"
