# SentinelMind

SentinelMind is a Flask MVP for AI-assisted incident analysis. Groq analyzes
submitted descriptions and security logs; the official Hindsight Python client
recalls prior analyst-confirmed outcomes before analysis and retains an outcome
only after an analyst confirms it. All recommendations are advisory. SentinelMind
does not block IP addresses, modify hosts, or execute response actions.

## Requirements

- Python 3.10+
- A Groq API key
- Hindsight Cloud API base URL and API key from your Hindsight Cloud account

Hindsight integration follows the official Python SDK documentation:
[Python client](https://hindsight.ai/oss/sdks/python),
[retain](https://hindsight.ai/oss/developer/api/retain), and
[recall](https://hindsight.ai/oss/developer/api/recall). It uses
`Hindsight(base_url=..., api_key=...)`, `client.recall(...)`, and
`client.retain(...)`. Set the exact Cloud API base URL shown in your account;
SentinelMind does not assume or invent a Cloud endpoint.

## Setup

```powershell
uv python install 3.12
uv venv .venv --python 3.12
uv pip install --python .venv\Scripts\python.exe -r requirements.txt
.\.venv\Scripts\Activate.ps1
Copy-Item .env.example .env
```

Edit `.env` with your own credentials and the Hindsight Cloud API base URL.
Never commit `.env`; `.gitignore` excludes it. The `.env.example` contains
placeholders only. When Hindsight variables are absent or Hindsight is
unavailable, analysis can continue without memory and the UI reports that
condition. Groq is required to produce an analysis.

Run the app from PowerShell:

```powershell
.\.venv\Scripts\python.exe app.py
```

Open `http://127.0.0.1:5000`. The app binds to loopback by default. Local
investigation history is stored in `instance/sentinelmind.sqlite3`; back it up
according to your local data-handling policy. Do not submit production secrets,
personal data, or sensitive logs to external services without authorization.

## Workflow and data handling

1. Submit an incident description and/or security logs.
2. SentinelMind attempts Hindsight recall before sending the incident and
   retrieved memories to Groq.
3. Groq returns attack types, severity, evidence, possible root causes, and
   defensive recommendations.
4. An analyst enters and explicitly confirms the actual incident outcome.
5. Only that analyst-entered, confirmed outcome is retained by Hindsight.
   Submitted logs and AI-generated analysis are not retained as verified
   outcomes. If memory storage fails, the confirmed outcome stays in local
   history with a retry option.

The sample cases in `data/synthetic_incidents.json` are synthetic. No external
incident data is included.

## Configuration

| Variable | Purpose |
| --- | --- |
| `GROQ_API_KEY` | Groq API credential |
| `GROQ_MODEL` | Chat model; defaults to `openai/gpt-oss-120b` |
| `HINDSIGHT_BASE_URL` | Exact API base URL provided by Hindsight Cloud |
| `HINDSIGHT_API_KEY` | Hindsight Cloud API credential |
| `HINDSIGHT_BANK_ID` | Memory bank id; defaults to `sentinelmind-incidents` |
| `SECRET_KEY` | Flask signing and CSRF key; provide a stable random value |
| `PORT` | Local development port; defaults to `5000` |

## Tests

Run the offline application tests:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

To run the live Hindsight retain/recall check, first configure
`HINDSIGHT_BASE_URL`, `HINDSIGHT_API_KEY`, and optionally `HINDSIGHT_BANK_ID`,
then set `RUN_HINDSIGHT_INTEGRATION=1` before running the test suite. This adds
a uniquely named synthetic record to the configured bank; it does not delete
or modify existing records. The test makes a fresh SDK client for its second
recall to verify the retained record remains available.
