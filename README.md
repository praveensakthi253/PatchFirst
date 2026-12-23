# PatchFirst

A container scan can list hundreds of vulnerabilities. PatchFirst is a local dashboard that helps a security
analyst decide which ones to fix first.

**Trivy scan → NVIDIA blueprint judges exploitability → priority rules → analyst review → report**

## What is mine and what is not

| Part | Made by |
|---|---|
| Finding vulnerabilities | [Trivy](https://github.com/aquasecurity/trivy) |
| AI exploitability analysis | [NVIDIA's vulnerability-analysis blueprint](https://github.com/NVIDIA-AI-Blueprints/vulnerability-analysis) |
| List of actively exploited flaws | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |
| Grouping, priority rules, safety checks, review history, AI accuracy test, report, dashboard | This project |

## Try it

Needs Python 3.12.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
streamlit run app.py
```

Click **Load sample data**. The sample is made up and labelled as sample data everywhere.

Run the tests with `python -m pytest`.

## Priority rules

The analyst's decision is used if there is one, otherwise the AI's. The first matching rule wins.

| # | Situation | Priority |
|---|---|---|
| 1 | Analyst says not affected | No action |
| 2 | AI says not affected, but it is on CISA's list | Needs review |
| 3 | AI says not affected, but it cannot be checked against CISA's list (the list is old, or the ID is not a CVE) | Needs review |
| 4 | AI says not affected | No action |
| 5 | On CISA's list | Fix now |
| 6 | Affected, critical or high | Fix now |
| 7 | Affected, any other severity | Fix soon |
| 8 | Unknown, critical, high or unrated | Needs review |
| 9 | Unknown, medium or low | Routine |

A failed, missing or unclear AI answer counts as unknown, never as safe.

## Scan a real image

Install Trivy **0.77.0** exactly. Versions 0.69.4 to 0.69.6 are malicious (CVE-2026-33634) and are blocked.
Do not use `latest`.

Download the file for your system and `trivy_0.77.0_checksums.txt` from the
[0.77.0 release](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0), then verify it **before** running
it. On an Apple silicon Mac:

```bash
grep macOS-ARM64.tar.gz trivy_0.77.0_checksums.txt | grep -v sigstore | shasum -a 256 -c
```

Then unpack it into the project's environment, so it is found whenever `.venv` is active:

```bash
tar -xzf trivy_0.77.0_macOS-ARM64.tar.gz -C .venv/bin trivy
```

Restart the dashboard and enter an image such as `python:3.9-slim`. Docker is not needed
to scan a public image.

## Add the AI analysis

Needs Docker Compose v2.24 or newer, about 20 GB of free disk, an [NVIDIA API key](https://build.nvidia.com/)
and a [Tavily key](https://app.tavily.com/). On Windows, use WSL.

```bash
git clone https://github.com/NVIDIA-AI-Blueprints/vulnerability-analysis.git
cd vulnerability-analysis
cp .env.example .env    # put both keys in this file, never in PatchFirst
bash deploy/compose.sh up --build -d --wait --wait-timeout 300
```

In PatchFirst, open **AI analysis**, choose one or two vulnerabilities and click **Check setup**. That makes no
AI calls. If the blueprint is not at `http://localhost:26466`, set `BLUEPRINT_URL`.

## Test the AI

In **Test the AI**, you judge each vulnerability before the tab shows how the AI did. Only your first answer for
each one counts, so changing it later cannot improve the score. The most important number is **Missed by AI**:
flaws the AI called safe and you did not.

## Known limits

- The Trivy version check has to run `trivy version`. It stops a bad version from scanning, but it cannot undo
  starting a malicious program. That is why you verify the download first.
- The AI's verdict is visible in the other tabs. An honest accuracy test relies on you not looking first.
- A flaw missing from CISA's list may still be exploited.
- Findings with only a Debian ID (`DSA-...`, `TEMP-...`) cannot be sent to the blueprint. An analyst must judge them.
- A real blueprint job has not been tested yet, so there are no accuracy results.
