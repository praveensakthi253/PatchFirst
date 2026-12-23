import itertools

import pytest

from patchfirst.blueprint import AFFECTED, NOT_AFFECTED, UNKNOWN, Verdict
from patchfirst.kev import KevList
from patchfirst.ranking import FIX_NOW, FIX_SOON, NEEDS_REVIEW, NO_ACTION, ROUTINE, decide, rank
from patchfirst.scanner import SEVERITIES, Finding
from patchfirst.store import Review


def ai(status):
    return None if status is None else Verdict("x", status)


def person(status):
    return None if status is None else Review("x", status, "reason", "tester", False)


@pytest.mark.parametrize("severity, in_kev, verdict, review, expected", [
    ("CRITICAL", True, NOT_AFFECTED, NOT_AFFECTED, NO_ACTION),   # rule 1
    ("LOW", True, NOT_AFFECTED, None, NEEDS_REVIEW),             # rule 2
    ("LOW", None, NOT_AFFECTED, None, NEEDS_REVIEW),             # rule 3
    ("CRITICAL", False, NOT_AFFECTED, None, NO_ACTION),          # rule 4
    ("LOW", True, UNKNOWN, None, FIX_NOW),                       # rule 5
    ("HIGH", False, AFFECTED, None, FIX_NOW),                    # rule 6
    ("MEDIUM", False, AFFECTED, None, FIX_SOON),                 # rule 7
    ("UNKNOWN", False, AFFECTED, None, FIX_SOON),                # rule 7
    ("HIGH", False, None, None, NEEDS_REVIEW),                   # rule 8
    ("UNKNOWN", False, None, None, NEEDS_REVIEW),                # rule 8
    ("MEDIUM", False, UNKNOWN, None, ROUTINE),                   # rule 9
])
def test_each_rule(severity, in_kev, verdict, review, expected):
    assert decide(severity, in_kev, ai(verdict), person(review))[0] == expected


def test_no_action_needs_a_clear_answer_in_every_combination():
    """Checks project rules 1, 2 and 3 against every possible input."""
    answers = (None, AFFECTED, NOT_AFFECTED, UNKNOWN, "garbage")
    for severity, in_kev, verdict, review in itertools.product(
        SEVERITIES, (True, False, None), answers, answers
    ):
        priority, _ = decide(severity, in_kev, ai(verdict), person(review))
        if review is not None:
            allowed = review == NOT_AFFECTED
        else:
            allowed = verdict == NOT_AFFECTED and in_kev is False
        assert (priority == NO_ACTION) == allowed, (severity, in_kev, verdict, review)


def test_analyst_always_overrides_the_ai():
    for severity, in_kev, review in itertools.product(
        SEVERITIES, (True, False, None), (AFFECTED, NOT_AFFECTED, UNKNOWN)
    ):
        results = {decide(severity, in_kev, ai(v), person(review))
                   for v in (None, AFFECTED, NOT_AFFECTED, UNKNOWN)}
        assert len(results) == 1


def test_sort_order():
    findings = [Finding("CVE-1900-0001", "LOW"), Finding("CVE-1900-0002", "HIGH", cvss=7.0),
                Finding("CVE-1900-0003", "HIGH", cvss=8.0), Finding("CVE-1900-0004", "LOW")]
    ranked = rank(findings, KevList(frozenset({"CVE-1900-0004"}), True, ""), {}, {})
    assert [r.finding.vuln_id[-1] for r in ranked] == ["4", "3", "2", "1"]
