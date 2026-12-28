# Autonomous Security Agent (ASA) — v3.0-hardened

## Highlights
- **Reports & UI:** Added JSON, HTML, and PDF `st.download_button` exports in **Previous Reports**, plus AST safety badges (`PASS` / `BLOCKED`).
- **Threat Intel Resilience:** Added connect/read timeout `(3, 6)`, quick retries with backoff, and automatic `logs/threat_cache.json` fallback.
- **AI Script Guardrail:** Added AST static safety inspection (`_check_script_safety`) before executing generated checks in `logs/ai_scripts/`.
- **Docs & Guardrails:** Added `USAGE.md`, target validation (`/24` guardrail), dry-run/authorization checks for self-healing, and duplicate PDF log cleanup.
- **Container Health:** Added a single Streamlit `/_stcore/health` `HEALTHCHECK` in `Dockerfile` and verified `asa-dashboard:healthcheck`.
