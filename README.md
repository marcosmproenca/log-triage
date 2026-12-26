# AIOps Log Triage Agent

Lightweight **Python 3.10+ CLI** (zero required dependencies) that analyzes Linux, Nginx, Docker, and Zabbix logs to detect anomalies, classify incident severity, group recurring errors, and generate actionable **Markdown** or **JSON** triage reports.

Works **100% offline** in heuristic mode and supports **optional LLM enrichment** (`OpenAI`, `Gemini`, or local `Ollama`).

Built by **[Marcos Proença](https://marcosmproenca.github.io)** — Automation, AIOps & Cloud Engineer.

---

## Features
- Detects high-impact operational incidents out of the box:
  - `OOM_KILLER`, `DISK_FULL`, `ZABBIX_HOST_DOWN` (`CRITICAL`)
  - `DB_CONNECTION_ERROR`, `HTTP_5XX_SPIKE`, `SSH_BRUTE_FORCE`, `TLS_CERT_ISSUE`, `SERVICE_CRASH` (`HIGH`)
  - `AUTH_DENIED` (`MEDIUM`), `GENERIC_ERROR` (`LOW`)
- Extracts timestamps (`first_seen` / `last_seen`) and top offending IPs.
- Outputs ready-to-paste **Markdown** (for tickets/Slack/GitHub) or structured **JSON** (for n8n, Ansible/AWX, or webhooks).
- Zero external packages required for core triage — runs cleanly anywhere Python 3.10+ is available.
- Includes `Dockerfile`, unit tests, realistic sample logs, and GitHub Actions CI.

---

## Quick Start

```bash
git clone https://github.com/marcosmproenca/aiops-log-triage-agent.git
cd aiops-log-triage-agent

# 1. Markdown triage report (offline heuristic mode)
python3 triage.py samples/incident.log

# 2. Save structured JSON report
python3 triage.py samples/incident.log --format json -o report.json

# 3. Multiple log files
python3 triage.py /var/log/syslog /var/log/nginx/error.log -o triage-report.md
```

### Optional LLM Summary Enrichment
```bash
# OpenAI
export OPENAI_API_KEY="your-key"
python3 triage.py samples/incident.log --llm openai

# Google Gemini
export GEMINI_API_KEY="your-key"
python3 triage.py samples/incident.log --llm gemini

# Local Ollama (private / no cloud cost)
python3 triage.py samples/incident.log --llm ollama
```

### Run with Docker
```bash
docker build -t aiops-log-triage .
docker run --rm -v $(pwd)/samples:/logs aiops-log-triage /logs/incident.log
```

---

## Run Tests
```bash
python3 -m unittest discover -s tests -v
```

---

## Automation Use Cases
- Pipe failed job logs from **GitHub Actions**, **Docker**, or **cron** into an incident ticket automatically.
- Trigger from **n8n / Make** webhooks and post formatted Markdown summaries to Slack, Telegram, or Jira.
- Pair with **Zabbix** alerts or **Ansible/AWX** runbooks for faster L2/L3 diagnostics.

---

## License
MIT
