from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from patchfirst.report import SAMPLE_NOTICE

APP = str(Path(__file__).parent.parent / "app.py")


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("PATCHFIRST_DB", str(tmp_path / "app.db"))
    return AppTest.from_file(APP, default_timeout=20).run()


def press(app, label, position=0):
    return [b for b in app.button if b.label == label][position].click().run()


def test_sample_is_labelled_and_a_review_changes_the_priority(app):
    assert not app.exception
    press(app, "Load sample data")
    assert not app.exception
    assert any(w.value == SAMPLE_NOTICE for w in app.warning)

    # On CISA's list, and the AI says not affected: it must wait for a person.
    app.selectbox(key="review-choice").select("CVE-1900-0002").run()
    assert app.subheader[0].value == "Needs review"
    app.radio[0].set_value("not_affected")
    app.text_area[0].set_value("Package is not loaded")
    next(t for t in app.text_input if t.label == "Your name").set_value("tester")
    press(app, "Save decision")
    assert not app.exception
    app.selectbox(key="review-choice").select("CVE-1900-0002").run()
    assert app.subheader[0].value == "No action"


def test_bad_image_shows_an_error(app):
    app.text_input[0].set_value("--help")
    press(app, "Scan image")
    assert not app.exception and "name:tag" in app.error[0].value
