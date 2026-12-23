"""PatchFirst dashboard. Display only: the logic lives in patchfirst/."""
import os

import streamlit as st

from patchfirst import blueprint, kev, ranking, report, sample
from patchfirst.blueprint import AFFECTED, NOT_AFFECTED, UNKNOWN, BlueprintError
from patchfirst.evaluate import evaluate
from patchfirst.scanner import ScanError, scan_image
from patchfirst.store import Job, Review, Store

DECISIONS = {AFFECTED: "Affected", NOT_AFFECTED: "Not affected", UNKNOWN: "Not sure yet"}

st.set_page_config(page_title="PatchFirst", layout="wide")
store = Store(os.environ.get("PATCHFIRST_DB", "patchfirst.db"))
state = st.session_state


def review_form(vuln_id, blind):
    with st.form(f"review-{blind}-{vuln_id}", clear_on_submit=True):
        status = st.radio("Is this image affected?", list(DECISIONS), index=2,
                          format_func=DECISIONS.get, horizontal=True)
        reason = st.text_area("Reason and evidence")
        reviewer = st.text_input("Your name")
        if st.form_submit_button("Save decision"):
            try:
                store.add_review(scan.key, Review(vuln_id, status, reason, reviewer, blind))
            except ValueError as exc:
                st.error(str(exc))
            else:
                st.rerun()


def show_finding(item):
    finding = item.finding
    # st.text shows outside text as is, so a scan cannot inject formatting or links.
    st.text(finding.title or "No title")
    st.text(f"Severity: {finding.severity.lower()}   CVSS: {finding.cvss or 'none'}")
    st.dataframe([{"Package": p.name, "Installed": p.installed, "Fixed in": p.fixed or "no fix listed",
                   "Found in": p.target} for p in finding.packages], hide_index=True)
    if finding.url:
        st.text(finding.url)


with st.sidebar:
    st.title("PatchFirst")
    image = st.text_input("Container image", placeholder="python:3.9-slim")
    if st.button("Scan image", type="primary"):
        try:
            with st.spinner("Scanning. The first scan also downloads Trivy's database."):
                state.scan, state.kev = scan_image(image), kev.load()
        except ScanError as exc:
            st.error(str(exc))
    if st.button("Load sample data"):
        state.scan, state.kev = sample.load(store)

if "scan" not in state:
    st.header("Decide which vulnerabilities to fix first")
    st.write("Scan a container image, or load the sample data to look around.")
    st.stop()

scan, kev_list = state.scan, state.kev
verdicts, history = store.verdicts(scan.key), store.history(scan.key)
ranked = ranking.rank(scan.findings, kev_list, verdicts, store.reviews(scan.key))
by_id = {item.finding.vuln_id: item for item in ranked}

st.header(scan.image)
if scan.sample:
    st.warning(report.SAMPLE_NOTICE)
if kev_list.current:
    st.caption(kev_list.note)
else:
    st.error(f"{kev_list.note} The AI alone cannot move anything to No action until it is updated.")

for column, priority in zip(st.columns(len(ranking.PRIORITIES)), ranking.PRIORITIES):
    column.metric(priority, sum(item.priority == priority for item in ranked))

findings_tab, review_tab, ai_tab, test_tab, report_tab = st.tabs(
    ["Findings", "Review", "AI analysis", "Test the AI", "Report"]
)

with findings_tab:
    if ranked:
        st.dataframe([{
            "Priority": item.priority,
            "ID": item.finding.vuln_id,
            "Severity": item.finding.severity.lower(),
            "On CISA's list": {True: "yes", False: "no", None: "not checked"}[item.in_kev],
            "AI verdict": item.verdict.status.replace("_", " ") if item.verdict else "not analysed",
            "Analyst": DECISIONS[item.review.status] if item.review else "not reviewed",
            "Fix available": "yes" if item.finding.has_fix else "no",
            "Reason": item.reason,
        } for item in ranked], hide_index=True)
    else:
        st.write("Trivy found no known vulnerabilities in this image.")

with review_tab:
    if by_id:
        chosen = st.selectbox("Vulnerability", list(by_id), key="review-choice")
        item = by_id[chosen]
        st.subheader(item.priority)
        st.write(item.reason)
        show_finding(item)
        if item.verdict:
            st.text(f"AI verdict: {item.verdict.status.replace('_', ' ')}. {item.verdict.detail}")
        review_form(chosen, blind=False)
        past = [{"Time": r.created_at, "Decision": DECISIONS[r.status], "Reviewer": r.reviewer,
                 "Reason": r.reason} for r in history if r.vuln_id == chosen]
        if past:
            st.write("Past decisions. These cannot be edited; a new decision adds a new row.")
            st.dataframe(past, hide_index=True)

with ai_tab:
    st.write("NVIDIA's vulnerability-analysis blueprint does this analysis. PatchFirst sends it the "
             "vulnerabilities and collects its answers.")
    if scan.sample:
        st.info("Scan a real image to use this. The sample image does not exist.")
    else:
        client = blueprint.Client()
        options = [v for v in by_id if blueprint.supported(v)]
        if len(options) < len(by_id):
            st.caption(f"{len(by_id) - len(options)} findings have no CVE or GHSA ID, so the blueprint "
                       "cannot analyse them. Judge those yourself.")
        picked = st.multiselect("Vulnerabilities to analyse", options)
        check, run = st.columns(2)
        check_clicked = check.button("Check setup (no AI calls)")
        run_clicked = run.button("Start analysis (uses AI credits)")
        if check_clicked or run_clicked:
            try:
                body = blueprint.build_request(scan.image, [by_id[v].finding for v in picked])
                client.ready()
                problems = client.preflight(body)
                for problem in problems:
                    st.error(problem)
                if not problems and check_clicked:
                    st.success("The blueprint is ready.")
                elif not problems:
                    job_id = client.submit(body)
                    store.add_job(Job(job_id, scan.key, scan.image, picked, "open"))
                    st.success("Analysis started.")
            except BlueprintError as exc:
                st.error(str(exc))
        for job in store.open_jobs(scan.key):
            st.text(f"Job {job.job_id}: {len(job.vuln_ids)} vulnerabilities")
            if st.button("Check for results", key=f"poll-{job.job_id}"):
                try:
                    reply = client.poll(job.job_id)
                except BlueprintError as exc:
                    st.error(str(exc))
                else:
                    if reply["status"] in blueprint.FINISHED:
                        answers = blueprint.read_verdicts(reply, job.image, job.vuln_ids)
                        store.finish_job(job, reply["status"], answers)
                        st.rerun()
                    st.info(f"Still {reply['status']}.")

with test_tab:
    st.write("Decide for yourself first, without looking at the AI's verdict in the other tabs. "
             "Your answers are then compared with the AI's. Aim for about 20.")
    waiting = [v for v in by_id if v in verdicts and by_id[v].review is None]
    if waiting:
        chosen = st.selectbox("Vulnerability", sorted(waiting), key="test-choice")
        show_finding(by_id[chosen])
        review_form(chosen, blind=True)
    else:
        st.info("Nothing left to test. Analyse more vulnerabilities in the AI analysis tab.")
    result = evaluate(verdicts, history)
    if result.total:
        if scan.sample:
            st.warning("These numbers come from sample data and say nothing about the real AI.")
        columns = st.columns(4)
        accuracy = "none" if result.accuracy is None else f"{result.accuracy:.0%}"
        columns[0].metric("AI matched you", accuracy, help="Out of the AI's clear answers only")
        columns[1].metric("Compared", result.total)
        columns[2].metric("Missed by AI", len(result.missed), help="AI said not affected; you said affected")
        columns[3].metric("No clear answer", len(result.no_answer))
        if result.missed:
            st.error("Missed by AI: " + ", ".join(result.missed))

with report_tab:
    text = report.build(scan, ranked, kev_list, history)
    st.download_button("Download report", text, file_name="patchfirst-report.md", mime="text/markdown")
    st.markdown(text)
