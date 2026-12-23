from patchfirst.blueprint import AFFECTED, NOT_AFFECTED, UNKNOWN, Verdict
from patchfirst.evaluate import evaluate
from patchfirst.store import Review


def person(vuln_id, status, blind=True):
    return Review(vuln_id, status, "r", "tester", blind)


def test_counts_each_kind_of_answer():
    verdicts = {k: Verdict(k, s) for k, s in {
        "ok": AFFECTED, "missed": NOT_AFFECTED, "alarm": AFFECTED, "none": UNKNOWN,
        "unsure": AFFECTED, "seen": AFFECTED}.items()}
    result = evaluate(verdicts, [
        person("ok", AFFECTED), person("missed", AFFECTED), person("alarm", NOT_AFFECTED),
        person("none", AFFECTED), person("unsure", UNKNOWN), person("seen", AFFECTED, blind=False),
        person("not analysed", AFFECTED),
    ])
    assert (result.correct, result.missed, result.false_alarms, result.no_answer) == (
        1, ["missed"], ["alarm"], ["none"])
    assert result.accuracy == 1 / 3
    assert result.total == 4


def test_changing_your_mind_after_seeing_the_ai_does_not_count():
    result = evaluate({"a": Verdict("a", AFFECTED)}, [person("a", NOT_AFFECTED), person("a", AFFECTED)])
    assert result.false_alarms == ["a"] and result.correct == 0


def test_no_data_gives_no_accuracy():
    assert evaluate({}, []).accuracy is None
