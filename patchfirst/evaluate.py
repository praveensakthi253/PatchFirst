"""Compare the AI's verdicts with a person's own, to see how far the AI can be trusted."""
from __future__ import annotations

from dataclasses import dataclass

from .blueprint import AFFECTED, NOT_AFFECTED, UNKNOWN, Verdict
from .store import Review


@dataclass(frozen=True)
class Evaluation:
    correct: int
    missed: list[str]  # AI said not affected, the person said affected. The dangerous mistake.
    false_alarms: list[str]  # AI said affected, the person said not affected. Costs time only.
    no_answer: list[str]  # AI gave no clear answer

    @property
    def answered(self) -> int:
        return self.correct + len(self.missed) + len(self.false_alarms)

    @property
    def total(self) -> int:
        return self.answered + len(self.no_answer)

    @property
    def accuracy(self) -> float | None:
        """Share of the AI's clear answers that match. None if there is nothing to measure."""
        return self.correct / self.answered if self.answered else None


def evaluate(verdicts: dict[str, Verdict], history: list[Review]) -> Evaluation:
    """Use each vulnerability's first review, and only if it was made without seeing the AI's answer.

    A later change of mind does not count, because by then the AI's answer has been shown.
    """
    first: dict[str, Review] = {}
    for review in history:
        first.setdefault(review.vuln_id, review)

    correct, missed, false_alarms, no_answer = 0, [], [], []
    for vuln_id, review in first.items():
        if not review.blind or review.status == UNKNOWN or vuln_id not in verdicts:
            continue
        answer = verdicts[vuln_id].status
        if answer not in (AFFECTED, NOT_AFFECTED):
            no_answer.append(vuln_id)
        elif answer == review.status:
            correct += 1
        elif answer == NOT_AFFECTED:
            missed.append(vuln_id)
        else:
            false_alarms.append(vuln_id)
    return Evaluation(correct, missed, false_alarms, no_answer)
