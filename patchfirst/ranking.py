"""Priority rules. The core of the project.

The status comes from the analyst if they have decided, otherwise from the AI.
The first matching rule wins:

  1. Not affected, decided by the analyst          -> No action
  2. Not affected, AI only, on CISA's list         -> Needs review
  3. Not affected, AI only, CISA check impossible  -> Needs review
  4. Not affected, AI only                         -> No action
  5. On CISA's list                                -> Fix now
  6. Affected, critical or high                    -> Fix now
  7. Affected, any other severity                  -> Fix soon
  8. Unknown, critical, high or unrated            -> Needs review
  9. Unknown, medium or low                        -> Routine
"""
from __future__ import annotations

from dataclasses import dataclass

from .blueprint import AFFECTED, NOT_AFFECTED, UNKNOWN, Verdict
from .kev import KevList
from .scanner import SEVERITIES, Finding
from .store import Review

FIX_NOW = "Fix now"
NEEDS_REVIEW = "Needs review"
FIX_SOON = "Fix soon"
ROUTINE = "Routine"
NO_ACTION = "No action"
PRIORITIES = (FIX_NOW, NEEDS_REVIEW, FIX_SOON, ROUTINE, NO_ACTION)


@dataclass(frozen=True)
class Ranked:
    finding: Finding
    priority: str
    reason: str
    in_kev: bool | None
    verdict: Verdict | None
    review: Review | None


def decide(
    severity: str, in_kev: bool | None, verdict: Verdict | None, review: Review | None
) -> tuple[str, str]:
    """Return (priority, reason) for one vulnerability."""
    by_analyst = review is not None
    status = review.status if review else verdict.status if verdict else UNKNOWN
    who = "Analyst" if by_analyst else "AI"

    if status == NOT_AFFECTED:
        if by_analyst:
            return NO_ACTION, "Analyst decided this image is not affected."
        if in_kev:
            return NEEDS_REVIEW, "AI says not affected, but attackers use this flaw. A person must confirm."
        if in_kev is None:
            return NEEDS_REVIEW, "AI says not affected, but it could not be checked against CISA's list."
        return NO_ACTION, "AI says not affected, and it is not on CISA's list."

    if in_kev:
        return FIX_NOW, "On CISA's list of actively exploited flaws, and not ruled out."
    if status == AFFECTED:
        if severity in ("CRITICAL", "HIGH"):
            return FIX_NOW, f"{who} says affected, and severity is {severity.lower()}."
        return FIX_SOON, f"{who} says affected, and severity is {severity.lower()}."

    # Anything unrecognised also lands here, so it is treated as unknown and never as safe.
    if severity in ("MEDIUM", "LOW"):
        return ROUTINE, f"Not known whether it is exploitable. Severity is {severity.lower()}."
    return NEEDS_REVIEW, f"Not known whether it is exploitable. Severity is {severity.lower()}."


def rank(
    findings: list[Finding], kev: KevList, verdicts: dict[str, Verdict], reviews: dict[str, Review]
) -> list[Ranked]:
    """Apply the rules to every finding and sort the most urgent first."""
    ranked = []
    for finding in findings:
        verdict, review = verdicts.get(finding.vuln_id), reviews.get(finding.vuln_id)
        in_kev = kev.check(finding.vuln_id)
        priority, reason = decide(finding.severity, in_kev, verdict, review)
        ranked.append(Ranked(finding, priority, reason, in_kev, verdict, review))
    return sorted(ranked, key=_sort_key)


def _sort_key(item: Ranked) -> tuple:
    finding = item.finding
    return (
        PRIORITIES.index(item.priority),
        item.in_kev is not True,
        SEVERITIES.index(finding.severity),
        -(finding.cvss or 0.0),
        not finding.has_fix,
        finding.vuln_id,
    )
