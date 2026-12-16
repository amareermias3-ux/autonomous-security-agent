import yaml
from core import llm


def analyze_threats(nmap_results, threat_intel_results, config_path="config/settings.yaml"):
    """
    Takes Nmap scan results and recent Threat Intel, asks LLM to correlate them.
    """
    if not nmap_results.get("open_ports"):
        return (
            "No open ports detected. The host may be offline, "
            "filtering probes via firewall/WAF, or have closed external ports."
        )

    context = "=== TARGET SCAN RESULTS ===\n"
    for port in nmap_results["open_ports"]:
        context += (
            f"Host: {port.get('host', 'unknown')} | "
            f"Port: {port.get('port')} | "
            f"Service: {port.get('service', 'unknown')}\n"
        )

    if threat_intel_results:
        context += "\n=== RECENT GLOBAL THREAT INTELLIGENCE (CVEs) ===\n"
        for cve in threat_intel_results[:5]:
            summary = str(cve.get("summary", ""))[:150]
            context += f"- {cve.get('id', 'CVE')}: {summary}...\n"

    prompt = f"""You are a Cybersecurity AI analyst.
Review the scan results and recent threat context below.
Write a concise 2-3 sentence risk assessment correlating the exposed services with potential threats.

{context}
Assessment:"""

    print("[*] AI is correlating scan results with global threats...")
    response = llm.query(prompt, config_path).strip()
    return response
