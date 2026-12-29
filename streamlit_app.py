import streamlit as st
import json
import os
from datetime import datetime
import yaml
import time
import threading
import altair as alt
import pandas as pd
import bcrypt
import sqlite3

# ─── Page Config ───
st.set_page_config(
    page_title="Autonomous Security Agent",
    page_icon="🛡️",
    layout="wide",
)

# ─── Database & User Manager ───
from modules import user_manager

# ─── Authentication Logic (SaaS Mode) ───
if "authenticated" not in st.session_state:
    st.session_state.authenticated = False

if not st.session_state.authenticated:
    st.title("🛡️ Autonomous Security Agent")
    st.markdown("Enterprise-grade AI Penetration Testing Platform")
    
    auth_tab1, auth_tab2 = st.tabs(["🔒 Login", "📝 Register"])
    
    with auth_tab1:
        login_user = st.text_input("Username", key="login_user")
        login_pass = st.text_input("Password", type="password", key="login_pass")
        if st.button("Login", type="primary", key="login_btn"):
            if user_manager.authenticate_user(login_user, login_pass):
                st.session_state.authenticated = True
                st.session_state.username = login_user
                st.rerun()
            else:
                st.error("❌ Invalid Username or Password")
                
    with auth_tab2:
        reg_user = st.text_input("New Username", key="reg_user")
        reg_pass = st.text_input("New Password (min 6 chars)", type="password", key="reg_pass")
        if st.button("Register", key="reg_btn"):
            if len(reg_pass) < 6:
                st.warning("Password must be at least 6 characters.")
            else:
                success, msg = user_manager.register_user(reg_user, reg_pass)
                if success:
                    st.success(msg + " Please login.")
                else:
                    st.error(msg)
                    
    st.stop()  # Stop executing further if not authenticated

# ─── Main App (If Authenticated) ───
st.title("🛡️ Autonomous Security Agent")
st.caption("Multi-host pentest dashboard · For authorized testing only")

# ─── Sidebar ───
st.sidebar.header("🔧 Scan Control")

u_info = user_manager.get_user_info(st.session_state.get("username", "Unknown"))
if u_info:
    st.sidebar.info(
        f"👤 **User:** {st.session_state['username']}\n\n"
        f"⭐ **Tier:** {u_info['tier']}\n\n"
        f"📊 **Scans Used:** {u_info['scans_used']}"
    )
    
    if u_info.get("role") == "admin":
        st.sidebar.success("👑 **Welcome, Admin!**")
        st.sidebar.metric("💰 Wallet Balance", f"${u_info['wallet']:.2f}")
    else:
        if u_info["tier"] == "Free":
            if st.sidebar.button("💳 Upgrade to Pro ($29/mo)", type="primary", key="upgrade_btn"):
                # Mock payment gateway
                conn = sqlite3.connect("logs/users.db")
                c = conn.cursor()
                c.execute("UPDATE users SET tier='Pro' WHERE username=?", (st.session_state["username"],))
                c.execute("UPDATE users SET wallet_balance = wallet_balance + 29.0 WHERE role='admin'")
                conn.commit()
                conn.close()
                st.sidebar.success("🎉 Upgraded to Pro! $29 added to Admin wallet.")
                st.rerun()

if st.sidebar.button("Logout", key="logout_btn"):
    st.session_state.authenticated = False
    st.rerun()

import ipaddress
import re

def _validate_target(raw_target: str):
    val = raw_target.strip()
    if not val:
        return False, "Enter a target IP, domain, or CIDR."
    try:
        ipaddress.ip_address(val)
        return True, ""
    except ValueError:
        pass
    try:
        net = ipaddress.ip_network(val, strict=False)
        if net.version == 4 and net.prefixlen < 24:
            return False, "For safe self-assessment, use a /24 or smaller IPv4 CIDR (or a single IP/domain)."
        return True, ""
    except ValueError:
        pass
    domain_pattern = r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
    if re.match(domain_pattern, val) and ("." in val or val.lower() == "localhost"):
        return True, ""
    return False, "Invalid target format. Enter a valid IP, domain (e.g., example.com), or CIDR (e.g., 192.168.1.0/24)."

with st.sidebar.form("scan_form"):
    target = st.text_input("Target (IP, Domain, or CIDR)", "192.168.8.1")
    intent = st.selectbox("Intent", ["full_scan", "deploy_honeypot"])
    use_llm = st.checkbox("LLM assessment (Ollama)", value=False)
    submitted = st.form_submit_button("🚀 Start Scan", type="primary")

if submitted:
    valid_target, target_err = _validate_target(target)
    if not valid_target:
        st.sidebar.error(target_err)
    else:
        st.session_state["scan_target"] = target.strip()
        st.session_state["scan_intent"] = intent
        st.session_state["scan_llm"] = use_llm
        # Clear previous results
        st.session_state.pop("scan_result", None)
        st.session_state.pop("scan_explain", None)
        st.session_state.pop("scan_report", None)
        st.rerun()

# ─── Main Dashboard ───
# Check Scan Limits
if "scan_target" in st.session_state and st.session_state.get("scan_result") is None:
    u_info = user_manager.get_user_info(st.session_state["username"])
    if u_info and u_info["tier"] == "Free" and u_info["scans_used"] >= 5:
        st.error("🚫 **Scan Limit Reached!** You have used your 5 free scans. Please upgrade to Pro on the sidebar.")
        st.stop()

# Run Scan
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
            
            report_path = agent.report(
                results,
                st.session_state["scan_target"],
                owner=st.session_state["username"],
            )
            st.session_state["scan_report"] = report_path
            
            # Increment scan count
            user_manager.increment_scan_count(st.session_state["username"])
        except Exception as e:
            st.error("Scan failed: " + str(e))

# Display Results
if "scan_result" in st.session_state:
    results = st.session_state["scan_result"]
    
    # 👑 ADMIN DASHBOARD 👑
    if u_info.get("role") == "admin":
        st.subheader("👑 Admin Control Center")
        col1, col2, col3 = st.columns(3)
        col1.metric("Total Revenue", f"${u_info['wallet']:.2f}")
        col2.metric("Withdrawable Funds", f"${u_info['wallet']:.2f}")
        col3.metric("Active Target", st.session_state["scan_target"])
        
        st.divider()
        st.subheader("💸 Withdraw Funds")
        w_col1, w_col2 = st.columns(2)
        with w_col1:
            # የዋሌት መጠን ከ 0 በላይ ከሆነ ብቻ ማውጣት እንዲችል
            if u_info['wallet'] > 0:
                withdraw_amount = st.number_input("Amount to Withdraw ($)", min_value=0.0, max_value=float(u_info['wallet']), value=float(u_info['wallet']), step=1.0)
            else:
                st.info("Your wallet balance is $0.00. Sell Pro subscriptions to withdraw funds.")
                withdraw_amount = 0.0
        with w_col2:
            withdraw_method = st.selectbox("Destination", ["Bank Account (Stripe)", "Crypto (USDT)", "PayPal"])
            
        if st.button("🚀 Initiate Withdrawal", type="primary"):
            if withdraw_amount > 0 and withdraw_amount <= u_info['wallet']:
                conn = sqlite3.connect("logs/users.db")
                c = conn.cursor()
                c.execute("UPDATE users SET wallet_balance = wallet_balance - ? WHERE username=?", (withdraw_amount, st.session_state['username']))
                conn.commit()
                conn.close()
                st.success(f"✅ ${withdraw_amount:.2f} withdrawal initiated via {withdraw_method}.")
                st.rerun()
            else:
                st.error("Invalid amount.")
        st.divider()

    # 📊 SCAN RESULTS 📊
    st.subheader("📊 Current Scan: " + st.session_state["scan_target"])

    nmap = results.get("nmap", {})
    msf = results.get("msf", {})

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Hosts", len(nmap.get("hosts", [])))
    c2.metric("Open Ports", len(nmap.get("open_ports", [])))
    c3.metric("HTTP Services", len(nmap.get("http_services", [])))
    c4.metric("Exploit Candidates", msf.get("count", 0))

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
        y='Count', tooltip=['Category', 'Count']
    ).properties(height=250)
    st.altair_chart(chart, width="stretch")
    st.divider()

    if "scan_explain" in st.session_state:
        st.info("🤖 **LLM Assessment**\n\n" + st.session_state["scan_explain"])

    # ─── Tabs ───
    tab1, tab2, tab3, tab4, tab5, tab6, tab7, tab8, tab9, tab10, tab11 = st.tabs([
        "🔍 Ports", "💣 Exploits", "🚨 NSE Vulns", "🌐 Web Vulns (Nuclei)", "🤖 AI Custom Tests", 
        "🧠 AI Threat Intel", "🛠️ Remediation", "🔐 TLS/PQC", "🕵️ Live Monitor", "📄 Raw JSON", "💬 AI Chat"
    ])

    with tab1:
        ports = nmap.get("open_ports", [])
        if ports:
            st.dataframe(ports, width="stretch")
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
                        st.info(f"ℹ️ **Check not supported** for `{exp}` on port {port}.")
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
            st.subheader("🌐 Web Application Vulnerabilities")

            # 1. Nuclei Results
            web_vulns = results.get("web_vulns", {})
            st.markdown("#### 🚨 Nuclei Scan (CVEs & Misconfigurations)")
            if web_vulns.get("count", 0) > 0:
                st.warning(f"Found {web_vulns['count']} web vulnerabilities!")
                for v in web_vulns["vulnerabilities"]:
                    st.error(f"[{v['severity'].upper()}] {v['name']} at {v['matched_at']}")
            elif web_vulns.get("skipped"):
                st.info(f"Nuclei skipped: {web_vulns.get('reason', 'Not available')}")
            else:
                st.success("No critical CVEs found by Nuclei.")

            st.divider()

            # 2. FFUF Results (Hidden Directories)
            st.markdown("#### 🕵️ Directory Fuzzing (Hidden Files/Admin Panels)")
            fuzz_res = results.get("dir_fuzzing", {})
            filtered_out = fuzz_res.get("filtered_out_count", 0)
            soft_lengths = fuzz_res.get("soft_404_lengths", [])

            if filtered_out > 0:
                st.info(
                    f"Filtered out {filtered_out} likely soft-404/catch-all responses "
                    f"(repeated lengths: {soft_lengths})."
                )

            if fuzz_res.get("count", 0) > 0:
                st.warning(f"Found {fuzz_res['count']} distinct hidden directories/pages!")
                for f in fuzz_res["findings"]:
                    st.info(f"Path: `{f['path']}` | Status Code: {f['status']} | Length: {f['length']}")
                if fuzz_res.get("truncated"):
                    st.caption("Showing first 50 filtered findings.")
            elif fuzz_res.get("skipped"):
                st.info(f"FFUF skipped: {fuzz_res.get('reason', 'Not available')}")
            else:
                st.info("No distinct hidden directories found.")

    with tab5:
        st.subheader("🤖 AI-Generated Custom Exploits")
        st.markdown("The AI analyzed your open ports and wrote custom Python scripts (WAF Evasion included).")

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

    with tab6:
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

    with tab7:
        st.subheader("🛠️ Automated Remediation Plan")
        rem = results.get("remediation_plan", "No remediation plan generated.")
        st.markdown(rem)

        st.divider()
        st.subheader("🩺 Self-Healing Execution (Safe Mode)")

        col1, col2 = st.columns(2)
        with col1:
            ssh_user = st.text_input("SSH Username", value="erscomas" if "localhost" in st.session_state['scan_target'] else "root")
        with col2:
            ssh_pass = st.text_input("SSH Password", type="password")

        if st.button("🤖 Generate Fix Command", type="secondary"):
            with st.spinner("AI is analyzing and generating a fix..."):
                from modules import auto_fix
                vuln_info = results.get("ai_threat_analysis", "General system hardening")
                cmd = auto_fix.generate_fix_command(st.session_state["scan_target"], vuln_info)
                st.session_state["generated_fix"] = cmd

        if "generated_fix" in st.session_state:
            st.warning("⚠️ **Review the command below before applying:**")
            st.code(st.session_state["generated_fix"], language="bash")

            from modules import auto_fix
            is_safe, reason = auto_fix.is_command_safe(st.session_state["generated_fix"])

            if not is_safe:
                st.error(f"🚨 **BLOCKED:** {reason}. The AI generated a destructive command.")
            else:
                dry_run = st.checkbox("🧪 Dry-run check first (preview command without applying changes)", value=True)
                confirm_auth = st.checkbox("I confirm this target is authorized and I understand this change may affect the system.")
                if st.button("⚡ Confirm & Execute Fix", type="primary"):
                    if not ssh_user.strip() or not ssh_pass:
                        st.error("Please enter both SSH username and SSH password.")
                    elif not confirm_auth:
                        st.warning("Please confirm target authorization before executing.")
                    elif dry_run:
                        st.info("🧪 Dry-run mode enabled: no changes were executed on the remote host.")
                        st.code(f"ssh {ssh_user.strip()}@{st.session_state['scan_target']} -- {st.session_state['generated_fix']}", language="bash")
                    else:
                        with st.spinner("Applying fix via SSH..."):
                            success, output, error = auto_fix.execute_ssh_command(
                                st.session_state["scan_target"],
                                ssh_user.strip(),
                                ssh_pass,
                                st.session_state["generated_fix"]
                            )
                            if success:
                                st.success("✅ Fix Applied Successfully!")
                                st.code(output, language="bash")
                            else:
                                st.error("❌ Failed to apply fix.")
                                st.code(error, language="bash")

    with tab8:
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

    with tab9:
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
                    from modules import recon_nmap, monitor, alerts
                    from modules.security_guards import (
                        append_audit_log,
                        resolve_authorized_target,
                    )

                    resolved_target, target_error = resolve_authorized_target(mon_target)
                    if target_error:
                        append_audit_log(
                            st.session_state["username"],
                            "monitor_start",
                            mon_target,
                            False,
                            target_error,
                        )
                        st.error(f"Monitor target is not authorized: {target_error}")
                    else:
                        monitor_actor = st.session_state["username"]
                        append_audit_log(
                            monitor_actor,
                            "monitor_start",
                            resolved_target,
                            True,
                            "Authorized target",
                        )
                        stop_event = threading.Event()
                        st.session_state.stop_monitor_event = stop_event

                        def mon_loop(target_ip, stop_event):
                            while not stop_event.is_set():
                                authorized_target, error = resolve_authorized_target(target_ip)
                                if error:
                                    append_audit_log(
                                        monitor_actor,
                                        "monitor_scan",
                                        target_ip,
                                        False,
                                        error,
                                    )
                                    with open("logs/live_monitor.log", "a") as log_file:
                                        log_file.write(
                                            f"[{datetime.now().strftime('%H:%M:%S')}] "
                                            f"Monitor stopped: target is no longer authorized.\n"
                                        )
                                    break
                                nmap_results = recon_nmap.run_scan(authorized_target)
                                old_state = monitor.get_previous_state(authorized_target)
                                alert_msg = monitor.compare_states(
                                    old_state, nmap_results, authorized_target
                                )

                                with open("logs/live_monitor.log", "a") as log_file:
                                    if alert_msg:
                                        alerts.send_telegram_alert(alert_msg)
                                        log_file.write(
                                            f"[{datetime.now().strftime('%H:%M:%S')}] "
                                            f"ALERT: {alert_msg.replace(chr(10), ' ')}\n"
                                        )
                                        monitor.save_current_state(authorized_target, nmap_results)
                                    elif not old_state:
                                        log_file.write(
                                            f"[{datetime.now().strftime('%H:%M:%S')}] "
                                            f"Baseline scan saved for {authorized_target}.\n"
                                        )
                                        monitor.save_current_state(authorized_target, nmap_results)
                                    else:
                                        log_file.write(
                                            f"[{datetime.now().strftime('%H:%M:%S')}] "
                                            "Scan OK. No changes.\n"
                                        )
                                stop_event.wait(120)

                        st.session_state.mon_thread = threading.Thread(
                            target=mon_loop,
                            args=(resolved_target, stop_event),
                            daemon=True,
                        )
                        st.session_state.mon_thread.start()
                        st.success("Monitoring started. The target is re-authorized before each scan.")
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

    with tab10:
        st.json(results)

    with tab11:
        st.subheader("💬 Security AI Chatbot (Pro Feature)")

        # ተጠቃሚው Pro ካልሆነ እንዳይጠቀም
        if u_info["tier"] != "Pro":
            st.warning("🔒 This is a premium feature. Please upgrade to Pro to chat with the AI.")
        else:
            st.markdown("Ask the AI anything about your scan results or general cybersecurity.")

            # የቻት ታሪክ ማስታወሻ (Session State)
            if "messages" not in st.session_state:
                st.session_state.messages = []

            # የቀድሞ መልእክቶችን አሳይ
            for message in st.session_state.messages:
                with st.chat_message(message["role"]):
                    st.markdown(message["content"])

            # አዲስ መልእክት ሲጻፍ
            if prompt := st.chat_input("E.g., How do I fix the SSH vulnerability?"):
                # የተጠቃሚውን መልእክት አሳይና አስቀምጥ
                st.session_state.messages.append({"role": "user", "content": prompt})
                with st.chat_message("user"):
                    st.markdown(prompt)

                # የ AI መልስ
                with st.chat_message("assistant"):
                    with st.spinner("AI is thinking..."):
                        from core import llm
                        clean_q = prompt.strip().lower()
                        if clean_q in {"hi", "hello", "hey", "ሰላም", "selam"}:
                            response = (
                                "Hello! I am your defensive cybersecurity assistant. "
                                "Ask me about your scan findings, patching/remediation steps, or general security concepts."
                            )
                        else:
                            scan_context = str(results.get("ai_threat_analysis", ""))[:600]
                            full_prompt = (
                                "You are a helpful defensive cybersecurity assistant providing safe, "
                                "educational, and remediation-focused guidance.\n"
                                f"Scan summary context: {scan_context}\n\n"
                                f"User Question: {prompt}\n\n"
                                "Answer clearly and concisely:"
                            )
                            response = llm.query(full_prompt)
                        st.markdown(response)

                # የ AI መልስን አስቀምጥ
                st.session_state.messages.append({"role": "assistant", "content": response})

    # Footer Buttons
    if "scan_report" in st.session_state:
        st.success("📄 Report saved: " + st.session_state["scan_report"])

    if st.button("🔄 Clear and start over", key="clear_btn"):
        for k in ["scan_target", "scan_intent", "scan_result", "scan_explain", "scan_report", "generated_fix"]:
            st.session_state.pop(k, None)
        st.rerun()

# ─── Previous Reports ───
st.divider()
st.subheader("📁 Previous Reports")
current_user = st.session_state.get("username")
current_user_info = user_manager.get_user_info(current_user) if current_user else None
current_role = current_user_info.get("role") if current_user_info else None
from core import reporter

reports = reporter.list_owned_reports(
    "output", current_user, is_admin=current_role == "admin"
)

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
                ai_checks = data.get("ai_custom_checks") or data.get("custom_checks") or []
                blocked_count = sum(
                    1 for c in ai_checks
                    if isinstance(c, dict) and (
                        c.get("safety_status") == "BLOCKED"
                        or "blocked" in str(c.get("output", "")).lower()
                    )
                )
                passed_count = sum(
                    1 for c in ai_checks
                    if isinstance(c, dict) and c.get("safety_status") == "PASS"
                )
                badge_txt = ""
                if ai_checks:
                    badge_txt = f" · AI Checks: PASS {passed_count} / BLOCKED {blocked_count}"
                st.caption(
                    "Hosts: " + str(s.get("hosts", 0))
                    + " · Ports: " + str(s.get("open_ports", 0))
                    + " · Exploits: " + str(s.get("exploit_candidates", 0))
                    + badge_txt
                )
            except Exception:
                st.caption("(could not read)")
        with col2:
            base = r[:-5]  # strip .json
            html_path = base + ".html"
            pdf_path = base + ".pdf"
            st.download_button(
                "JSON",
                data=open(r, "rb").read(),
                file_name=os.path.basename(r),
                mime="application/json",
                key=f"dl_json_{os.path.basename(r)}",
            )
            if os.path.exists(html_path):
                st.download_button(
                    "HTML",
                    data=open(html_path, "rb").read(),
                    file_name=os.path.basename(html_path),
                    mime="text/html",
                    key=f"dl_html_{os.path.basename(html_path)}",
                )
            if os.path.exists(pdf_path):
                st.download_button(
                    "PDF",
                    data=open(pdf_path, "rb").read(),
                    file_name=os.path.basename(pdf_path),
                    mime="application/pdf",
                    key=f"dl_pdf_{os.path.basename(pdf_path)}",
                )
