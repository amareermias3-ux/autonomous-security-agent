import nmap
import yaml

def run_scan(target, custom_port=None):
    try:
        with open("config/settings.yaml") as f:
            cfg = yaml.safe_load(f)
        enable_nse = cfg.get("target", {}).get("enable_nse", False)
    except:
        enable_nse = False

    nm = nmap.PortScanner()
    
    # Base arguments
    args = '-sV -T4'
    
    # If a specific port is given, scan ONLY that port
    if custom_port:
        args += f' -p {custom_port}'
        print(f"[*] Nmap targeting specific port: {custom_port}")

    # Add NSE vulnerability scripts if enabled
    if enable_nse:
        print("[*] Nmap NSE (Vulnerability Scripts) enabled. This may take longer...")
        args += ' --script vuln'

    nm.scan(hosts=target, arguments=args)
    
    # ... (የቀረው ኮድ ሳይለወጥ እንደቀድሞው ይቀጥል) ...    
    result = {
        "open_ports": [], 
        "http_services": [], 
        "tls_services": [], 
        "hosts": [],
        "vulnerabilities": [] # <--- NSE ውጤቶችን ለማስቀመጥ
    }
    
    for host in nm.all_hosts():
        result["hosts"].append(host)
        for proto in nm[host].all_protocols():
            for port in nm[host][proto]:
                if nm[host][proto][port]['state'] == 'open':
                    service = nm[host][proto][port].get('name', '')
                    
                    result["open_ports"].append({
                        "host": host, "port": port, "service": service
                    })
                    
                    if service in ['http', 'https']:
                        result["http_services"].append(port)
                    if service in ['https', 'ssl'] or port == 443:
                        result["tls_services"].append(port)
                        
                    # --- NSE Output Parsing ---
                    script_output = nm[host][proto][port].get('script', {})
                    if script_output:
                        for script_name, output in script_output.items():
                            output_str = str(output)
                            # ውሸት ስጋቶችን (False Positives) አጣራ
                            if "Couldn't find" in output_str or "Script execution failed" in output_str or "ERROR:" in output_str:
                                continue # ዝለል
                            
                            clean_output = output_str[:500]
                            result["vulnerabilities"].append({
                                "host": host,
                                "port": port,
                                "script": script_name,
                                "output": clean_output
                            })
    return result
