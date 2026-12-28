# Autonomous Security Agent (ASA) - Usage Guide

## 1. Purpose
ASA is an open-source, self-hosted security assessment and hardening platform for organizations to audit their own IPs, domains, CIDRs (up to /24 in the UI guardrail), websites, and digital assets so security teams can identify exposure and remediate weaknesses before adversaries exploit them.

## 2. Start the Dashboard
Run:
  cd ~/autonomous-security-agent
  source venv/bin/activate
  streamlit run streamlit_app.py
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
2. Verify command-safety checks pass.
3. Keep Dry-run check first enabled to preview before touching a host.
4. Confirm target authorization and SSH credentials only when ready to apply changes.

## 6. Reports & CI
- Reports are written to output/ (JSON, HTML, PDF) and listed under Previous Reports.
- GitHub Actions CI (.github/workflows/ci.yml) checks Python syntax and sample YAML config on pushes and PRs.

## AST Guardrail & Indirection Coverage

`_check_script_safety` in `modules/ai_hacker.py` enforces static AST checks before custom scripts execute:

- **Direct & dunder calls:** Blocks restricted calls (`eval`, `exec`, `__import__`, etc.) and unsafe attribute chains (`os.system`, `subprocess.run`, etc.).
- **Import & symbol aliases:** Tracks `import ... as ...` module aliases and `from ... import ...` bindings (including `from os import system` and `from subprocess import run as r`).
- **Module indirection:** Resolves `sys.modules["<mod>"]` subscripts, `importlib.import_module` calls on restricted modules (including aliased `importlib` imports), and `__loader__` module-loading calls.
- **Dynamic attribute & scope lookups:** Resolves `getattr(mod, "attr")`, `vars(mod)["attr"]`, `__builtins__["..."]`, `globals()["__builtins__"]["..."]`, and `locals()["__builtins__"]["..."]`, plus assigned aliases.
