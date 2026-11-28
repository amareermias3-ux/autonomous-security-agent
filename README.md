# 🛡️ Autonomous Security Agent (ASA)

**The Next-Generation Self-Evolving AI Red Teaming Platform.**

[![Docker Pulls](https://img.shields.io/badge/Docker-Ready-blue?logo=docker)](https://hub.docker.com)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)](https://python.org)
[![License](https://img.shields.io/badge/License-Educational%20Only-red.svg)](#-legal-disclaimer)

ASA is an enterprise-grade, fully autonomous cybersecurity agent. It doesn't just scan for vulnerabilities; it understands them, writes remediation scripts, and monitors your network continuously, alerting you only when it matters.

## ✨ Features

| Module | Description |
|--------|-------------|
| 🧠 **AI-Powered Analysis** | Uses local LLMs (Ollama) to correlate scan results with global threat intelligence (CVEs) and generate human-readable risk assessments. |
| 🛠️ **Self-Healing Remediation** | Generates exact, context-aware Bash/PowerShell commands and playbooks to fix the vulnerabilities it finds. |
| 🕵️ **Continuous Monitoring** | Runs silently in the background. If a new port opens or a service changes, it instantly sends a Telegram alert. |
| 🔍 **Deep Recon** | Multi-host Nmap scanning, Metasploit exploit matching (scored and deduplicated), and Domain/Subdomain enumeration. |
| 📊 **Executive Reporting** | Generates beautiful, boardroom-ready PDF reports, alongside JSON and HTML formats. |
| 🐳 **Dockerized** | Zero-configuration deployment. Runs flawlessly on any OS with Docker installed. |

## 🚀 Quick Start (Using Docker)

The easiest way to run ASA is via Docker.

```bash
# 1. Clone the repository
git clone https://github.com/amareermias3-ux/autonomous-security-agent.git
cd autonomous-security-agent

# 2. Configure your authorized targets and Telegram token
nano config/settings.yaml

# 3. Build and run
docker build -t security-agent .
docker run -d --name agent --cap-add=NET_RAW -p 8501:8501 security-agent
