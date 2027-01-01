# LogTriage Agents

[![CI](https://github.com/MHKhan50/log-threat-triage-agents/actions/workflows/ci.yml/badge.svg)](https://github.com/MHKhan50/log-threat-triage-agents/actions/workflows/ci.yml)

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25127347.svg)](https://doi.org/10.5281/zenodo.25127347)

### Local Multi-Agent AI Cyber Threat Intelligence Research Lab

LogTriage Agents is a locally hosted, multi-agent defensive cyber threat intelligence research lab. It analyzes synthetic or explicitly authorized, sanitized security logs and generates structured findings, risk assessments, and defensive recommendations.

**Main finding (real data):** Supervised detectors held up on later logs.

## Easy start (no terminal needed)

1. Download this repository (green **Code** button → **Download ZIP**) and unzip it, or clone it.
2. On a Mac, double-click **`start.command`** (the first time, right-click → Open, because it was downloaded).
   On Windows or Linux, run the same steps by hand: `pip install -r requirements.txt` then `streamlit run app.py`.
3. The page opens in your browser.

It uses a free local model through [Ollama](https://ollama.com): install it once and run `ollama pull mistral:7b && ollama pull qwen2.5:7b && ollama pull llama3.1:8b && ollama pull qwen2.5:3b && ollama pull llama3.2:3b`. Nothing leaves your computer.

## Real-data study: HDFS logs, random vs time split
`hdfs_study/` tests log anomaly detectors on the public HDFS_v1 logs (LogHub; 11.2M lines, 575,061 labelled block
sessions; downloaded at run time, not stored here). Question: does a detector that looks good on a random split still
work when trained on earlier logs and tested on later ones? Models: logistic regression, gradient boosting, isolation
forest, PCA residual. Kaggle (CPU, Internet on): `notebooks/hdfs_study_cpu.ipynb`.

### Results (Kaggle CPU)
575,061 labelled block sessions, 55 log templates after masking, 2.9% anomalous. The logs cover about 38 hours
(9 Nov 2008 20:35 to 11 Nov 11:04), so the time split tests on roughly the last 8 hours. Every template in the test
sets also appeared in training. Anomalies were rarer later on: 3.3% of training blocks, 1.5% of time-split test blocks.

![F1, precision and recall on the random and time splits](hdfs_study/results/hdfs_split.png)

| Model | Random split F1 [95% CI] | Time split F1 [95% CI] | Time split precision / recall |
|---|---|---|---|
| Logistic regression | 0.969 [0.964, 0.973] | 0.968 [0.962, 0.974] | 0.999 / 0.939 |
| Gradient boosting | 0.989 [0.986, 0.991] | **0.993 [0.989, 0.995]** | 1.000 / 0.985 |
| Isolation forest | 0.059 [0.050, 0.068] | 0.038 [0.036, 0.040] | 0.019 / 0.808 |
| PCA residual | 0.873 [0.864, 0.880] | 0.029 [0.028, 0.031] | 0.015 / 1.000 |

1. **Supervised detectors held up on later logs.** Logistic regression and boosting scored the same on the time split
   as on the random one (F1 0.97 and 0.99). With labels and no new templates, HDFS is close to solved for them.
2. **The unsupervised PCA detector collapsed.** Its F1 fell from 0.87 to 0.03. On the later logs it flagged nearly every
   block: precision 0.015 equals the anomaly rate (0.0146), which is what alarming on everything gives. Its
   threshold, set on normal blocks from earlier logs, no longer separated normal from abnormal. A random split hides
   this completely.
3. **Isolation forest was weak on both splits** (F1 0.04-0.06) on these count vectors.
4. **What this means for triage.** A label-free detector needs its alarm threshold re-estimated as the logs change;
   a random-split score says nothing about that. This matches the SKAB pump-rig study in `industrial-fault-triage-agentbench`, where a
   threshold set on one healthy run produced alarms on almost every normal point.

**Follow-up: re-set the threshold on the new logs, without labels.** Each unsupervised threshold was re-set at the
99th percentile of the scores of the first 10% of the later logs (no labels used), and both thresholds were scored on
the remaining 90% (103,512 blocks, 1.3% anomalous).

| Detector | Threshold | F1 [95% CI] | Precision | Recall | Share of blocks flagged |
|---|---|---|---|---|---|
| PCA residual | from earlier logs | 0.026 [0.025, 0.027] | 0.013 | 1.00 | 97.9% |
| PCA residual | **re-set on new logs** | **0.896 [0.882, 0.907]** | 1.00 | 0.81 | 1.0% |
| Isolation forest | from earlier logs | 0.035 [0.033, 0.037] | 0.018 | 0.87 | 63.3% |
| Isolation forest | re-set on new logs | 0.004 [0.002, 0.008] | 0.004 | 0.01 | 1.9% |

5. **A label-free re-set rescued PCA.** Taking the threshold from a slice of the new logs brought its F1 from 0.03 to
   0.90 with no false alarms: its scores still ranked anomalies first, only the cut-off had gone stale. Isolation
   forest's scores did not separate anomalies at all, so moving its threshold only traded false alarms for misses.

Limits: one system and 38 hours of logs; one split seed; the 99.5th / 99th percentile thresholds are one choice among
several. Status: complete for this question; the synthetic triage prototype above is unchanged.

## Raw server logs (no SIEM needed)

Most small businesses have one Linux server and no SIEM. `logtriage scan` reads its two standard logs directly,
read-only, and needs no model:

```bash
python -m logtriage scan /var/log/auth.log /var/log/nginx/access.log              # English
python -m logtriage scan examples/auth.log examples/access.log --lang ur-roman    # sample logs, Roman Urdu
python -m logtriage scan ... --model llama3.1:8b                                   # optional local summary
```

| Log | What it finds |
|---|---|
| `auth.log` / `secure` | SSH password guessing per IP (10+ failures); a **successful login after guessing**, and any sudo command that account ran next; refused sudo |
| Web access log (nginx/Apache combined) | SQL injection, path traversal, XSS and command-injection patterns (URL-decoded); requests for `.env`, `.git/`, backups and admin panels; scanner tools (sqlmap, nikto, nuclei...); error bursts; and the two that matter most: **an attack request that was not refused** and **a sensitive file served with 200** |

Each finding lists the exact log lines it rests on (`file:line`) and a score that is the visible sum of its parts,
for example `failed logins 24 + usernames tried 15 + public source 10 + login after failures 35 + admin command
after that login 10 + seen in both logs 10`. An IP that appears in both logs is reported as one story.

Two common false alarms are avoided on purpose: a user who mistypes a password a few times and then logs in as
themselves, and search-engine crawlers. The optional model summary is checked: any IP address or number in it that
the logs do not contain is listed under **Check**.

On the sample logs: guessing that ended in a login and a `sudo wget` is **HIGH (100)**; a leaked `.env` file is
**HIGH (80)**; SQL injection with one request answered 200 is **MEDIUM (65)**; a refused sudo is **MEDIUM (45)**.

Limits: patterns, not a full WAF or IDS; log formats other than OpenSSH syslog and the combined format are not
read; scores are a review order set by hand, not a calibrated probability.

## System Architecture

```mermaid
flowchart TD
    A["Synthetic / Authorized Security Logs"] --> B["Log Parser"]
    B --> C["Threat Intelligence Agent"]
    C --> D["Risk Assessment Agent"]
    D --> E["False Positive Review Agent"]
    E --> F["Defensive Response Agent"]
    F --> G["Coordinator Agent"]
    G --> H["Final Research Report"]
    B --> I["Deterministic Risk Engine"]
    I --> G
    H --> J["Streamlit Dashboard"]
    H --> K["Markdown / PDF Export"]
```

## Key Features

- Multi-agent AI security analysis using local Ollama models.
- Threat intelligence and risk assessment.
- False-positive review.
- Defensive response recommendations.
- Deterministic heuristic risk scoring.
- Interactive Streamlit dashboard.
- Markdown and PDF report exports.
- Automated parser and risk-engine tests.

## Multi-Agent Architecture

| Agent | Responsibility |
|---|---|
| Threat Intelligence Agent | Reviews security events and identifies notable patterns |
| Risk Assessment Agent | Evaluates defensive review priorities |
| False Positive Review Agent | Considers benign explanations and evidence gaps |
| Defensive Response Agent | Suggests safe defensive actions |
| Coordinator Agent | Combines findings into a final report |

## Technology Stack

- Python 3.11
- Streamlit
- Ollama
- Locally hosted language models
- Pandas
- ReportLab
- Pytest

## Requirements

- macOS, Linux, or Windows
- Python 3.11
- Ollama installed and running
- Required Ollama models downloaded

The workflow uses these models by default:

- `mistral:7b`
- `qwen2.5:7b`
- `qwen2.5:3b`
- `llama3.2:3b`
- `llama3.1:8b`

Download the models with Ollama before running the application.

## Installation

Clone the repository:

```bash
git clone https://github.com/MHKhan50/log-threat-triage-agents.git
cd log-threat-triage-agents
```

Create and activate a virtual environment:

```bash
python3.11 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

Start Ollama and download the required models:

```bash
ollama pull mistral:7b
ollama pull mistral:7b && ollama pull qwen2.5:7b && ollama pull llama3.1:8b && ollama pull qwen2.5:3b && ollama pull llama3.2:3b
ollama pull qwen2.5:3b
ollama pull llama3.2:3b
ollama pull llama3.1:8b
```

Run the application:

```bash
streamlit run app.py
```

Open the local Streamlit address displayed in your terminal, usually:

`http://localhost:8501`

## Run Tests

```bash
python -m pytest -v
```

## Risk Scoring

The risk engine assigns deterministic heuristic scores to help prioritize defensive review.

These scores are review-priority indicators, not probabilities of compromise. They are not calibrated predictions and should be interpreted alongside relevant evidence and analyst judgment.

## Responsible Use & Safety

LogTriage Agents is designed for defensive research and security analysis.

- Use synthetic or explicitly authorized, sanitized logs only.
- Do not submit passwords, access tokens, personal data, or other secrets.
- Treat log contents and AI-generated findings as untrusted input.
- Validate all findings and recommendations with a qualified human analyst.
- No live network scanning, exploitation, malware execution, credential theft, stealth, or persistence functionality is intended.

## Limitations

- **Real-data study:** One system and 38 hours of logs; one split seed; the 99.5th / 99th percentile thresholds are one choice among several.

## Development

```bash
make install   # dependencies
make test      # unit tests
make lint      # ruff lint and format check
make run       # open the app at http://localhost:8501
make docker    # build and run the container
```

Every push runs lint and tests on Python 3.10 and 3.12 (GitHub Actions).

## Project Structure

```text
log-threat-triage-agents/
├── app.py
├── logtriage/
│   ├── workflow.py
│   ├── ollama.py
│   ├── log_parser.py
│   ├── risk.py
│   └── report.py
├── data/
│   └── synthetic_defensive_logs.csv
├── research/
│   └── paper_outline.md
├── tests/
│   ├── test_parser.py
│   └── test_risk.py
├── requirements.txt
├── .env.example
└── README.md
```

## Licence

MIT. See `LICENSE`.

## How to cite

```bibtex
@software{hussain2026logtriage,
  author = {Hussain, Muzammal},
  title  = {{LogTriage Agents: local multi-agent triage of authorised security logs}},
  year   = {2026},
  url    = {https://github.com/MHKhan50/log-threat-triage-agents}
}
```

### Command line

```bash
pip install -e .
logtriage --help
```

`logtriage` is installed as a command; the page (`app.py` or `start.command`) works as before.

## Logs and code together (with MÜHENDİS)

```bash
muhendis scan --root ~/Developer/site --json > scan.json
python -m logtriage scan access.log auth.log --code-scan scan.json
```

The report gains a section that pairs each attack seen in the logs with a matching weakness that
[MÜHENDİS](https://github.com/MHKhan50/muhendis-code-agent) found in the code:
- SQL injection attempts with SQL built from strings;
- command injection with shell commands or `eval` on data;
- requests for secret files with secrets or debug mode left in the code.

Each pair names the log line and the code line, so the fix starts where the code is both attacked and weak. A match
is a reason to look first, not proof that the attack worked.


## Use it as an MCP server

MCP (Model Context Protocol) is the open standard agents and AI apps use to find and call each other's tools.
`logtriage-mcp` (or `python -m logtriage.mcp_server`) starts logtriage as an MCP server over stdio, with no extra packages:
its commands become tools that MUAVİN, other agents, or any MCP client can call. Commands that serve, send, publish
or delete are not offered, so a person still takes those steps. A client configuration looks like:

```json
{"mcpServers": {"logtriage": {"command": "logtriage-mcp"}}}
```

## Authors

**Muzammal Hussain**

Software engineer, data scientist and AI researcher based in Glasgow, United Kingdom (ORCID: [0009-0001-2570-5686](https://orcid.org/0009-0001-2570-5686)).

## More log sources, detections and reports

```bash
python -m logtriage.events_cli examples/more/auth_more.log examples/more/ufw.log examples/more/windows_security.csv \
    --sigma examples/more --share --client "Corner Shop" --lang ur --out out
```

- reads syslog, JSON lines, CSV, Windows Security event exports and ufw/iptables firewall logs, recognising the
  format by itself; every line also gets a Drain-style template (`<IP>`, `<NUM>`, `<USER>`)
- finds password spraying (many accounts, few tries each), logins at night, at weekends or from a new address, new
  admins and accounts, cleared audit logs, port scans, one-off log patterns and volume spikes, with no labels needed
- names the MITRE ATT&CK technique for each finding and runs Sigma rules (the common selection/filter subset)
- joins alerts about the same account, address or host into incidents; past analyst verdicts drop repeated false
  alarms; asset importance (`--assets`) moves the score
- a response checklist per finding; blocking, locking and deleting always stay a person's decision
- analyst summary in English or Roman Urdu, a daily count, a dashboard in the four project colours, drift between an
  older and a newer log (`--baseline`), a pseudonymised copy for sharing, a plain report for small clients, and each
  incident written as a SOCSentry case (`cases.json`)
