# Autonomous Security Agent (ASA) - Usage Guide

## 1. Purpose
ASA is an open-source, self-hosted security assessment and hardening platform for organizations to audit their own IPs, domains, CIDRs (up to /24 in the UI guardrail), websites, and digital assets so security teams can identify exposure and remediate weaknesses before adversaries exploit them.

## 2. Start the Dashboard
The dashboard binds to loopback by default. For remote access, put it behind a TLS-terminating reverse proxy; do not expose Streamlit's HTTP port directly.

Set `ASA_MSF_RPC_PASSWORD` before running the container/start script. To create an administrator, also set `ASA_ADMIN_USERNAME` and `ASA_ADMIN_PASSWORD` (at least 12 characters). No default administrator is created.

Run:
  cd ~/autonomous-security-agent
  source venv/bin/activate
  streamlit run streamlit_app.py --server.address "${ASA_STREAMLIT_ADDRESS:-127.0.0.1}" --server.port 8501
Then open [http://127.0.0.1:8501](http://127.0.0.1:8501) in your browser.

## 3. Run a Scan
1. Enter an authorized target IP, domain, or CIDR in Target (IP, Domain, or CIDR).
2. Choose Intent (full_scan or deploy_honeypot).
3. Toggle LLM assessment (Ollama) if your local Ollama instance is running.
4. Click Start Scan.

## 4. Review Findings
- Ports & NSE Vulns: Open services and Nmap NSE indicators.
- Web Vulns (Nuclei): Local Nuclei template status (skipped if templates are missing) and FFUF findings with repeated soft-404 response lengths filtered out.
- AI Threat Intel & Remediation: Correlated analysis, cached/live CVE intel, and fix steps.
- AI Chat: Defensive assistant with greeting handling and scan context.

## 5. Safe Self-Healing Execution
1. Generate a reviewable fix command under Remediation -> Self-Healing Execution (Safe Mode).
2. Only the narrow `systemctl stop/disable` and `ufw allow/deny` command allowlist can execute.
3. Keep Dry-run check first enabled to preview before touching a host.
4. SSH targets must resolve within the authorized scope and have a matching key in the system `known_hosts`; unknown host keys are rejected.

## 6. Reports & CI
- Reports are written to output/ (JSON, HTML, PDF); Previous Reports shows only reports owned by the signed-in user. Legacy reports without owner metadata are hidden.
- GitHub Actions CI (.github/workflows/ci.yml) runs compilation, tests, Bandit, and pip-audit on pushes and PRs.
- Temporary pip-audit exceptions are recorded in `security/pip-audit-allowlist.json`; they apply only to the listed package version and expire on the recorded date. Expired or malformed entries fail CI, and new unlisted advisories remain blocking.

## Generated Code Safety

Model-generated Python is not executed. The service-check tab uses a fixed TCP connection/banner check and does not claim that an open connection alone proves a vulnerability.
