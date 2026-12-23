import make_sample
from patchfirst import ranking, report, sample
from patchfirst.kev import KevList
from patchfirst.scanner import Finding, Package, Scan
from patchfirst.store import Store


def test_sample_goes_through_the_real_parsers(tmp_path):
    store = Store(tmp_path / "t.db")
    scan, kev = sample.load(store)
    sample.load(store)  # Loading twice must be harmless
    ranked = ranking.rank(scan.findings, kev, store.verdicts(scan.key), {})
    assert scan.sample and len(ranked) == len(make_sample.ROWS)
    assert all(r.finding.vuln_id.startswith("CVE-1900-") for r in ranked)
    assert {r.priority for r in ranked} == set(ranking.PRIORITIES)
    text = report.build(scan, ranked, kev, [])
    assert report.SAMPLE_NOTICE in text
    assert "NVIDIA" in text


def test_sample_files_are_up_to_date(tmp_path, monkeypatch):
    monkeypatch.setattr(make_sample, "FOLDER", tmp_path)
    make_sample.main()
    for path in tmp_path.iterdir():
        assert path.read_text() == (sample.FOLDER / path.name).read_text()


def test_outside_text_cannot_break_the_report():
    finding = Finding("CVE-1900-0001", "LOW", packages=[Package("a|b\n# x <script> [l](u)", "1")])
    kev = KevList(frozenset(), True, "note")
    text = report.build(Scan("x:1", "id", [finding]), ranking.rank([finding], kev, {}, {}), kev, [])
    assert "a\\|b # x &lt;script&gt; \\[l\\](u) 1" in text
    assert "SAMPLE" not in text
