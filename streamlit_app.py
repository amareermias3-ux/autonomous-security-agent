import streamlit as st
import json
import os
import glob
from datetime import datetime
import yaml
import time
import threading
import altair as alt
import pandas as pd
import bcrypt

# ─── Page Config ───
st.set_page_config(
    page_title="Autonomous Security Agent",
    page_icon="🛡️",
    layout="wide",
)

# ─── Authentication Logic (Bcrypt) ───
# Fallback hash for 'admin123'
DEFAULT_HASH = "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"

try:
    with open("config/settings.yaml") as f:
        config = yaml.safe_load(f)
    DASHBOARD_PASS_HASH = config.get("dashboard", {}).get("password_hash", DEFAULT_HASH)
except Exception:
    DASHBOARD_PASS_HASH = DEFAULT_HASH

if "authenticated" not in st.session_state:
    st.session_state.authenticated = False

if not st.session_state.authenticated:
    st.title("🔒 Secure Login")
    st.markdown("Please enter the dashboard password to access the security agent.")
    password = st.text_input("Password", type="password")
    if st.button("Login", type="primary", key="login_btn"):
        try:
            if bcrypt.checkpw(password.encode('utf-8'), DASHBOARD_PASS_HASH.encode('utf-8')):
                st.session_state.authenticated = True
                st.rerun()
            else:
                st.error("❌ Invalid Password")
        except ValueError:
            st.error("❌ System Error: Invalid hash format in config/settings.yaml")
    st.stop()  # Stops the rest of the app from loading if not logged in

# ─── Main App (If Authenticated) ───
st.title("🛡️ Autonomous Security Agent")
st.caption("Multi-host pentest dashboard · For authorized testing only")

# ─── Sidebar ───
st.sidebar.header("🔧 Scan Control")

if st.sidebar.button("Logout", key="logout_btn"):
    st.session_state.authenticated = False
    st.rerun()

with st.sidebar.form("scan_form"):
    target = st.text_input("Target (IP, Domain, or CIDR)", "192.168.8.1")
    intent = st.selectbox("Intent", ["full_scan", "deploy_honeypot"])
    use_llm = st.checkbox("LLM assessment (Ollama)", value=False)
    submitted = st.form_submit_button("🚀 Start Scan", type="primary")

if submitted:
    if not target:
        st.sidebar.error("Enter a target")
    else:
        st.session_state["scan_target"] = target
        st.session_state["scan_intent"] = intent
        st.session_state["scan_llm"] = use_llm
        # Clear previous results to trigger a fresh scan
        st.session_state.pop("scan_result", None)
        st.session_state.pop("scan_explain", None)
        st.session_state.pop("scan_report", None)
        st.rerun()

# ─── Run Scan ───
if "scan_target" in st.session_state and "scan_result" not in st.session_state:
    from core.agent import AutonomousAgent
    with st.spinner("Scanning " + st.session_state["scan_target"] + "... Please wait."):
        try:
            agent = AutonomousAgent()
            results = agent.execute(
                st.session_state["scan_target"],
                st.session_state["scan_intent"],
            )
            st.session_state["scan_result"] = results
            
            if st.session_state.get("scan_llm"):
                with st.spinner("Asking LLM for assessment..."):
                    st.session_state["scan_explain"] = agent.explain(results)
            
            report_path = agent.report(results, st.session_state["scan_target"])
            st.session_state["scan_report"] = report_path
        except Exception as e:
            st.error("Scan failed: " + str(e))

# ─── Show Current Scan ───
if "scan_result" in st.session_state:
    results = st.session_state["scan_result"]
    st.subheader("📊 Current Scan: " + st.session_state["scan_target"])

    nmap = results.get("nmap", {})
    msf = results.get("msf", {})

    # Metrics row
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Hosts", len(nmap.get("hosts", [])))
    c2.metric("Open Ports", len(nmap.get("open_ports", [])))
    c3.metric("HTTP Services", len(nmap.get("http_services", [])))
    c4.metric("Exploit Candidates", msf.get("count", 0))

    # --- Risk Visualization Chart ---
    st.markdown("### 📊 Risk Distribution")
    chart_data = pd.DataFrame({
        "Category": ["Open Ports", "HTTP Services", "Exploit Candidates", "NSE Vulns"],
        "Count": [
            len(nmap.get("open_ports", [])), 
            len(nmap.get("http_services", [])), 
            msf.get("count", 0),
            len(nmap.get("vulnerabilities", []))
        ]
    })
    
    chart = alt.Chart(chart_data).mark_bar(color="#ff4b4b").encode(
        x=alt.X('Category', sort=None, axis=alt.Axis(labelAngle=0)),
        y='Count',
        tooltip=['Category', 'Count']
    ).properties(height=250)
    
    st.altair_chart(chart, width="stretch")
    st.divider()

    # LLM assessment (If checked in sidebar)
    if "scan_explain" in st.session_state:
        st.info("🤖 **LLM Assessment**\n\n" + st.session_state["scan_explain"])

    # ─── Tabs (Fixed Order) ───
    tab1, tab2, tab3, tab4, tab5, tab6, tab7, tab8, tab9 = st.tabs([
        "🔍 Ports", "💣 Exploits", "🚨 NSE Vulns", "🤖 AI Custom Tests", 
        "🧠 AI Threat Intel", "🛠️ Remediation", "🔐 TLS/PQC", "🕵️ Live Monitor", "📄 Raw JSON"
    ])

    with tab1:
        ports = nmap.get("open_ports", [])
        if ports:
            st.dataframe(ports, width="stretch")
            
            # Port Distribution Pie Chart
            df_ports = pd.DataFrame(ports)
            if not df_ports.empty and 'service' in df_ports.columns:
                st.markdown("#### Port Services Distribution")
                service_counts = df_ports['service'].value_counts().reset_index()
                service_counts.columns = ['Service', 'Count']
                pie_chart = alt.Chart(service_counts).mark_arc(innerRadius=50).encode(
                    theta=alt.Theta(field="Count", type="quantitative"),
                    color=alt.Color(field="Service", type="nominal"),
                    tooltip=['Service', 'Count']
                ).properties(height=300)
                st.altair_chart(pie_chart, width="stretch")
        else:
            st.info("No open ports found")

    with tab2:
        cands = msf.get("candidates", [])
        if cands:
            display = []
            for c in cands:
                display.append({
                    "Service": c.get("service", ""),
                    "Hosts": ", ".join(c.get("hosts", [])),
                    "Ports": ", ".join(str(p) for p in c.get("ports", [])),
                    "Exploit": c.get("exploit", ""),
                    "Score": c.get("score", 0),
                })
            st.dataframe(display, width="stretch")
            
            # Active Check Results
            st.divider()
            st.subheader("💥 Active Exploit Verification (Top 3)")
            active_checks = results.get("active_checks", [])
            if active_checks:
                for chk in active_checks:
                    status = chk.get("status", "UNKNOWN")
                    exp = chk.get("exploit", "Unknown")
                    port = chk.get("port", "?")
                    
                    if status == "VULNERABLE":
                        st.error(f"🚨 **VULNERABLE!** The target is exploitable via `{exp}` on port {port}.")
                    elif status == "SAFE":
                        st.success(f"✅ **SAFE.** The exploit `{exp}` on port {port} was checked and the target is NOT vulnerable.")
                    elif status == "NOT_SUPPORTED":
                        st.info(f"ℹ️ **Check not supported** for `{exp}` on port {port}. Manual verification needed.")
                    else:
                        st.warning(f"⚠️ **{status}** for `{exp}` on port {port}.")
            else:
                st.info("No active checks were performed.")
        else:
            st.info("No exploit candidates")

    with tab3:
        vulns = nmap.get("vulnerabilities", [])
        if vulns:
            st.warning(f"Found {len(vulns)} potential vulnerabilities via Nmap NSE.")
            for v in vulns:
                with st.expander(f"Port {v['port']} - {v['script']}"):
                    st.code(v['output'], language="text")
        else:
            st.success("No vulnerabilities detected by NSE scripts (or NSE is disabled).")

    with tab4:
        st.subheader("🤖 AI-Generated Custom Exploits")
        st.markdown("The AI analyzed your open ports and wrote custom Python scripts to test them.")
        
        ai_tests = results.get("ai_custom_tests", [])
        if ai_tests:
            for test in ai_tests:
                port = test.get("port", "?")
                service = test.get("service", "?")
                output = test.get("output", "")
                script_path = test.get("script_path", "")
                
                is_vulnerable = "VULNERABLE" in output.upper()
                
                with st.expander(f"Port {port} ({service}) - {'🚨 VULNERABLE' if is_vulnerable else '✅ SECURE'}", expanded=is_vulnerable):
                    if is_vulnerable:
                        st.error(output)
                    else:
                        st.success(output)
                        
                    st.caption(f"AI Script saved at: `{script_path}`")
                    try:
                        with open(script_path, "r") as f:
                            code = f.read()
                        st.code(code, language="python")
                    except:
                        pass
        else:
            st.info("No AI custom tests were performed.")

    with tab5:
        st.subheader("🧠 AI Threat Analysis")
        ai_text = results.get("ai_threat_analysis", "No AI analysis available.")
        st.info(ai_text)
        
        st.subheader("🌍 Latest Threat Intelligence (CVEs)")
        intel = results.get("threat_intel", [])
        if isinstance(intel, list) and intel:
            for item in intel:
                st.markdown(f"**{item['id']}** (CVSS: {item['cvss']})")
                st.caption(item['summary'])
        else:
            st.warning("No threat intel data found.")

    with tab6:
        st.subheader("🛠️ Automated Remediation Plan")
        rem = results.get("remediation_plan", "No remediation plan generated.")
        st.markdown(rem)

    with tab7:
        pqc = results.get("pqc", [])
        if isinstance(pqc, list) and pqc:
            for item in pqc:
                host = item.get("host", "?")
                res = item.get("result", {})
                
                threat_level = res.get("threat_level", "UNKNOWN")
                reason = res.get("threat_reason", "")
                raw_info = res.get("raw_info") or res.get("error") or ""
                
                with st.expander(f"Host: {host} - Status: {threat_level}", expanded=True):
                    if threat_level == "CRITICAL":
                        st.error(f"🔴 **QUANTUM VULNERABLE:** {reason}")
                    elif threat_level == "WARNING":
                        st.warning(f"🟡 **WARNING:** {reason}")
                    elif threat_level == "SAFE":
                        st.success(f"🟢 **QUANTUM SAFE:** {reason}")
                    else:
                        st.info(f"ℹ️ **STATUS UNKNOWN:** {reason}")
                        
                    st.code(raw_info, language="text")
        else:
            st.info("No TLS data found.")

    with tab8:
        st.subheader("🕵️ Continuous Monitoring (Live)")
        st.markdown("Run the background monitor directly from the dashboard.")
        
        col1, col2 = st.columns([3, 1])
        with col1:
            mon_target = st.text_input("Monitor Target (IP or Domain)", "192.168.8.1", key="mon_target")
        with col2:
            st.write("") 
            st.write("")
            if st.button("▶️ Start Monitor", type="primary", key="start_mon_btn"):
                if "mon_thread" not in st.session_state or not st.session_state.mon_thread.is_alive():
                    stop_event = threading.Event()
                    st.session_state.stop_monitor_event = stop_event
                    
                    def mon_loop(target_ip, stop_event):
                        from modules import recon_nmap, monitor, alerts
                        while not stop_event.is_set():
                            nmap_results = recon_nmap.run_scan(target_ip)
                            old_state = monitor.get_previous_state(target_ip)
                            alert_msg = monitor.compare_states(old_state, nmap_results, target_ip)
                            
                            with open("logs/live_monitor.log", "a") as f:
                                if alert_msg:
                                    alerts.send_telegram_alert(alert_msg)
                                    f.write(f"[{datetime.now().strftime('%H:%M:%S')}] ALERT: {alert_msg.replace(chr(10), ' ')}\n")
                                    monitor.save_current_state(target_ip, nmap_results)
                                else:
                                    if not old_state:
                                        f.write(f"[{datetime.now().strftime('%H:%M:%S')}] Baseline scan saved for {target_ip}.\n")
                                        monitor.save_current_state(target_ip, nmap_results)
                                    else:
                                        f.write(f"[{datetime.now().strftime('%H:%M:%S')}] Scan OK. No changes.\n")
                            
                            stop_event.wait(120)
                            
                    st.session_state.mon_thread = threading.Thread(target=mon_loop, args=(mon_target, stop_event), daemon=True)
                    st.session_state.mon_thread.start()
                    st.success("Monitoring started in background. Wait 2 minutes for the first scan.")
                else:
                    st.warning("Monitor is already running.")

        if st.button("⏹️ Stop Monitor", key="stop_mon_btn"):
            if "stop_monitor_event" in st.session_state:
                st.session_state.stop_monitor_event.set()
            st.warning("Stopping monitor...")

        st.divider()
        st.markdown("#### 📜 Live Logs")
        
        log_file = "logs/live_monitor.log"
        if os.path.exists(log_file):
            with open(log_file, "r") as f:
                logs = f.read()
            st.text_area("Event Log", logs, height=300, disabled=True)
            if st.button("Clear Logs", key="clear_logs_btn"):
                open(log_file, "w").close()
                st.rerun()
        else:
            st.info("No logs yet. Start the monitor to see live events.")

    with tab9:
        st.json(results)

    # Buttons below tabs
    if "scan_report" in st.session_state:
        st.success("📄 Report saved: " + st.session_state["scan_report"])

    if st.button("🔄 Clear and start over", key="clear_btn"):
        for k in ["scan_target", "scan_intent", "scan_result", "scan_explain", "scan_report"]:
            st.session_state.pop(k, None)
        st.rerun()

# ─── Previous Reports ───
st.divider()
st.subheader("📁 Previous Reports")
reports = sorted(glob.glob("output/report_*.json"), reverse=True)[:10]

if not reports:
    st.info("No previous reports found.")
else:
    for r in reports:
        col1, col2 = st.columns([3, 1])
        with col1:
            st.write("**" + os.path.basename(r) + "**")
            try:
                with open(r) as f:
                    data = json.load(f)
                s = data.get("summary", {})
                st.caption(
                    "Hosts: " + str(s.get("hosts", 0))
                    + " · Ports: " + str(s.get("open_ports", 0))
                    + " · Exploits: " + str(s.get("exploit_candidates", 0))
                )
            except Exception:
                st.caption("(could not read)")
        with col2:
            html_file = r.replace(".json", ".html")
            if os.path.exists(html_file):
                st.write("🌐 HTML available")
