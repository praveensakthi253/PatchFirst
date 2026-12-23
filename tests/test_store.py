import sqlite3

import pytest

from patchfirst.blueprint import AFFECTED, NOT_AFFECTED, UNKNOWN, Verdict
from patchfirst.store import Job, Review, Store


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "test.db")


def review(status=AFFECTED, reason="because", reviewer="tester"):
    return Review("CVE-1900-0001", status, reason, reviewer, False)


def test_new_decision_adds_a_row(store):
    store.add_review("k", review(AFFECTED))
    store.add_review("k", review(NOT_AFFECTED))
    assert [r.status for r in store.history("k")] == [AFFECTED, NOT_AFFECTED]
    assert store.reviews("k")["CVE-1900-0001"].status == NOT_AFFECTED
    assert store.history("another image") == []


@pytest.mark.parametrize("sql", ["UPDATE reviews SET status='affected'", "DELETE FROM reviews"])
def test_database_refuses_to_change_reviews(store, sql):
    store.add_review("k", review())
    with sqlite3.connect(store.path) as db, pytest.raises(sqlite3.IntegrityError):
        db.execute(sql)
    assert len(store.history("k")) == 1


@pytest.mark.parametrize("bad", [review("safe"), review(reason=" "), review(reviewer="")])
def test_incomplete_reviews_are_rejected(store, bad):
    with pytest.raises(ValueError):
        store.add_review("k", bad)


def test_latest_verdict_wins_and_odd_status_is_unknown(store):
    store.add_verdicts("k", [Verdict("a", NOT_AFFECTED), Verdict("b", "safe")])
    store.add_verdicts("k", [Verdict("a", UNKNOWN)])
    assert {k: v.status for k, v in store.verdicts("k").items()} == {"a": UNKNOWN, "b": UNKNOWN}


def test_job_is_finished_only_once(store):
    job = Job("j", "k", "x:1", ["a"], "open")
    store.add_job(job)
    assert store.open_jobs("k") == [job]
    store.finish_job(job, "success", [Verdict("a", AFFECTED)])
    store.finish_job(job, "success", [Verdict("a", NOT_AFFECTED)])
    assert store.open_jobs("k") == []
    assert store.verdicts("k")["a"].status == AFFECTED
