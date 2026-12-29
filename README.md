# 🛡️ Autonomous Security Agent (ASA)

**AI-Assisted Security Assessment, Vulnerability Analysis & Monitoring Platform**

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)](#)
[![Docker Ready](https://img.shields.io/badge/Docker-Ready-blue?logo=docker)](#)

Autonomous Security Agent (ASA) is a modular security assessment and monitoring platform built with Python, Streamlit, Nmap, Metasploit RPC, Nuclei, FFUF, ChromaDB, and local LLMs via Ollama. It supports authorized target scanning, threat correlation, report generation (JSON, HTML, PDF), continuous monitoring with Telegram alerts, and an interactive Streamlit dashboard.

## ⚠️ Legal Disclaimer & Authorized Use

This project is intended **strictly for authorized security testing, lab environments, educational research, and defensive auditing**. You must obtain explicit written permission before scanning or testing any network, host, domain, or application. The authors assume no liability for misuse or unauthorized activity.

## ✨ Key Features

- **Authorized Scope Enforcement:** Validates IPs, CIDRs, and resolved hostnames against `config/settings.yaml` for scans, monitors, service checks, and SSH remediation.
- **Reconnaissance & Web Scanning:** Integrates `python-nmap` (including optional NSE scripts), `nuclei`, and `ffuf` directory fuzzing.
- **Exploit Candidate & Active Check:** Correlates discovered services with Metasploit modules and runs safe `check()` verification via `pymetasploit3`.
- **AI Analysis & RAG Memory:** Uses Ollama (`core/llm.py`) and ChromaDB (`modules/rag_memory.py`) to correlate scan findings and CVE threat intelligence.
- **TLS / Post-Quantum Check:** Inspects TLS endpoints with OpenSSL (`modules/pqc_checker.py`) to highlight classical key exchange vs. PQC readiness.
- **Reporting & Continuous Monitoring:** Exports JSON, HTML, and PDF reports (`output/`) and monitors targets with Telegram notifications.
- **Interactive Dashboard:** Multi-tab Streamlit interface (`streamlit_app.py`) with user accounts, scan history, and live monitor controls.
- **Read-only Checks & Protected Reports:** Uses fixed TCP/banner checks instead of executing model-generated code; dashboard reports are filtered by their recorded owner.

The dashboard binds to `127.0.0.1` by default. For remote access, keep it behind a TLS-terminating reverse proxy. The optional `ASA_STREAMLIT_ADDRESS` override should only be used with network access restricted to that proxy.

Set `ASA_MSF_RPC_PASSWORD` before starting `start.sh`. To provision an administrator, set both `ASA_ADMIN_USERNAME` and a unique `ASA_ADMIN_PASSWORD` of at least 12 characters. The legacy built-in administrator account is removed during database initialization.

## 📁 Project Structure

- `main.py` — CLI entry point (single scan, `--ask`, `--explain`, `--monitor`)
- `streamlit_app.py` — Web dashboard interface
- `core/agent.py` — Main orchestration and scan pipeline
- `core/llm.py` & `core/reporter.py` — LLM client and JSON/HTML report generator
- `modules/` — Nmap, Metasploit, web scanners, threat intel, RAG memory, PQC checker, PDF reporter, and monitoring modules
- `config/settings.yaml` & `.env.example` — Configuration and environment templates
- `Dockerfile` & `start.sh` — Container build and startup scripts

## 🚀 Installation & Setup

### 1. Clone and Create Virtual Environment

```bash
git clone [https://github.com/amareermias3-ux/autonomous-security-agent.git](https://github.com/amareermias3-ux/autonomous-security-agent.git)
cd autonomous-security-agent
python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
